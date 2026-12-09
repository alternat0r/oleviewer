// analysis.cpp - triage of a loaded Document (no regex: hand-written scanners keep the exe small)
#include <windows.h>
#include <bcrypt.h>
#include "analysis.h"
#include "render.h"
#include "xlm.h"
#include "rtf.h"
#include "shellcode.h"
#include "zip.h"
#include "cfb.h"
#include <set>
#include <map>
#include <functional>
#include <algorithm>
#include <cwctype>
#include <cmath>

// ------------------------------------------------------------------ hashing (Windows CNG)
bool HashBytes(const wchar_t* alg, const uint8_t* p, size_t n, std::wstring& hex) {
    hex.clear();
    BCRYPT_ALG_HANDLE a = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptOpenAlgorithmProvider(&a, alg, nullptr, 0) < 0) return false;
    DWORD len = 0, got = 0;
    bool ok = BCryptGetProperty(a, BCRYPT_HASH_LENGTH, (PUCHAR)&len, sizeof(len), &got, 0) >= 0 &&
              BCryptCreateHash(a, &h, nullptr, 0, nullptr, 0, 0) >= 0;
    while (ok && n) {
        ULONG chunk = n > 0x40000000 ? 0x40000000 : (ULONG)n;
        ok = BCryptHashData(h, (PUCHAR)p, chunk, 0) >= 0;
        p += chunk; n -= chunk;
    }
    uint8_t out[64];
    if (ok && len <= sizeof(out)) ok = BCryptFinishHash(h, out, len, 0) >= 0; else ok = false;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(a, 0);
    if (!ok) return false;
    static const wchar_t* hx = L"0123456789abcdef";
    for (DWORD i = 0; i < len; i++) { hex += hx[out[i] >> 4]; hex += hx[out[i] & 15]; }
    return true;
}

const wchar_t* SeverityName(Severity s) {
    static const wchar_t* n[] = { L"Info", L"Low", L"Medium", L"High" };
    return n[s];
}

// ------------------------------------------------------------------ keyword table
namespace {
enum Match { M_IDENT, M_STRING, M_IDENT_SUB };   // exact identifier / substring of a string literal / substring of identifier
struct Kw { const wchar_t* word; Match m; Severity sev; const wchar_t* cat; const wchar_t* desc; };

const Kw kKw[] = {
    // execution
    { L"Shell", M_IDENT, SEV_HIGH, L"Execution", L"Runs an external program (Shell)" },
    { L"ShellExecute", M_IDENT_SUB, SEV_HIGH, L"Execution", L"Runs a program via ShellExecute" },
    { L"MacScript", M_IDENT, SEV_HIGH, L"Execution", L"Runs AppleScript" },
    { L"wscript.shell", M_STRING, SEV_HIGH, L"Execution", L"Uses WScript.Shell to run commands" },
    { L"shell.application", M_STRING, SEV_HIGH, L"Execution", L"Uses Shell.Application" },
    { L"powershell", M_STRING, SEV_HIGH, L"Execution", L"Invokes PowerShell" },
    { L"cmd.exe", M_STRING, SEV_HIGH, L"Execution", L"Invokes cmd.exe" },
    { L"cmd /c", M_STRING, SEV_HIGH, L"Execution", L"Runs a command line" },
    { L"mshta", M_STRING, SEV_HIGH, L"Execution", L"Invokes mshta (HTML application)" },
    { L"rundll32", M_STRING, SEV_HIGH, L"Execution", L"Invokes rundll32" },
    { L"regsvr32", M_STRING, SEV_HIGH, L"Execution", L"Invokes regsvr32" },
    { L"certutil", M_STRING, SEV_HIGH, L"Execution", L"Invokes certutil (often used to decode/download)" },
    { L"bitsadmin", M_STRING, SEV_HIGH, L"Execution", L"Invokes bitsadmin (download)" },
    { L"win32_process", M_STRING, SEV_HIGH, L"Execution", L"Creates a process through WMI" },
    { L"CreateObject", M_IDENT, SEV_MEDIUM, L"Execution", L"Instantiates a COM object" },
    { L"GetObject", M_IDENT, SEV_MEDIUM, L"Execution", L"Binds to a COM object / WMI" },
    { L"CallByName", M_IDENT, SEV_MEDIUM, L"Obfuscation", L"Calls a member by name (hides calls)" },
    // download
    { L"URLDownloadToFile", M_IDENT_SUB, SEV_HIGH, L"Download", L"Downloads a file (urlmon)" },
    { L"xmlhttp", M_STRING, SEV_HIGH, L"Download", L"HTTP request object (XMLHTTP)" },
    { L"winhttp", M_STRING, SEV_HIGH, L"Download", L"HTTP request object (WinHttp)" },
    { L"net.webclient", M_STRING, SEV_HIGH, L"Download", L".NET WebClient (PowerShell download)" },
    { L"downloadfile", M_STRING, SEV_HIGH, L"Download", L"DownloadFile call" },
    { L"downloadstring", M_STRING, SEV_HIGH, L"Download", L"DownloadString call" },
    { L"internetexplorer.application", M_STRING, SEV_MEDIUM, L"Download", L"Automates Internet Explorer" },
    { L"adodb.stream", M_STRING, SEV_MEDIUM, L"File system", L"Writes binary data with ADODB.Stream" },
    { L"SaveToFile", M_IDENT, SEV_MEDIUM, L"File system", L"Saves a stream to disk" },
    { L"ResponseBody", M_IDENT, SEV_MEDIUM, L"Download", L"Reads an HTTP response body" },
    // Win32 / injection
    { L"Declare", M_IDENT, SEV_MEDIUM, L"Win32 API", L"Declares a Windows API function" },
    { L"VirtualAlloc", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Allocates executable memory" },
    { L"VirtualProtect", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Changes memory protection" },
    { L"RtlMoveMemory", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Copies raw memory" },
    { L"WriteProcessMemory", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Writes into another process" },
    { L"CreateThread", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Starts a thread (shellcode runner)" },
    { L"CreateRemoteThread", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Starts a thread in another process" },
    { L"EnumSystemLocales", M_IDENT_SUB, SEV_HIGH, L"Injection", L"Callback abuse to run shellcode" },
    { L"LoadLibrary", M_IDENT_SUB, SEV_HIGH, L"Win32 API", L"Loads a DLL" },
    { L"GetProcAddress", M_IDENT_SUB, SEV_HIGH, L"Win32 API", L"Resolves API addresses dynamically" },
    { L"kernel32", M_STRING, SEV_MEDIUM, L"Win32 API", L"References kernel32" },
    // obfuscation
    { L"StrReverse", M_IDENT, SEV_MEDIUM, L"Obfuscation", L"Reverses strings" },
    { L"Base64", M_IDENT_SUB, SEV_MEDIUM, L"Obfuscation", L"Base64 decoding" },
    { L"Chr", M_IDENT, SEV_LOW, L"Obfuscation", L"Builds strings from character codes" },
    { L"ChrW", M_IDENT, SEV_LOW, L"Obfuscation", L"Builds strings from character codes" },
    { L"ChrB", M_IDENT, SEV_LOW, L"Obfuscation", L"Builds strings from character codes" },
    { L"Xor", M_IDENT, SEV_LOW, L"Obfuscation", L"XOR operations (possible decoding)" },
    // file system / persistence / self-modification
    { L"Kill", M_IDENT, SEV_LOW, L"File system", L"Deletes files" },
    { L"CreateTextFile", M_IDENT, SEV_MEDIUM, L"File system", L"Creates a file" },
    { L"scripting.filesystemobject", M_STRING, SEV_MEDIUM, L"File system", L"Uses FileSystemObject" },
    { L"Environ", M_IDENT, SEV_LOW, L"File system", L"Reads environment variables (paths)" },
    { L"RegWrite", M_IDENT, SEV_MEDIUM, L"Persistence", L"Writes the registry" },
    { L"currentversion\\run", M_STRING, SEV_HIGH, L"Persistence", L"Registry Run key (autostart)" },
    { L"\\startup", M_STRING, SEV_MEDIUM, L"Persistence", L"Startup folder path" },
    { L"schtasks", M_STRING, SEV_HIGH, L"Persistence", L"Creates a scheduled task" },
    { L"VBProject", M_IDENT, SEV_HIGH, L"Self-modification", L"Accesses the VBA project (code injection)" },
    { L"CodeModule", M_IDENT, SEV_HIGH, L"Self-modification", L"Modifies VBA code" },
    { L"accessvbom", M_STRING, SEV_HIGH, L"Self-modification", L"Disables VBA object model protection" },
    // PowerShell / cmd (mostly seen after decoding)
    { L"invoke-item", M_STRING, SEV_HIGH, L"Execution", L"Starts a file with PowerShell (Invoke-Item)" },
    { L"start-process", M_STRING, SEV_HIGH, L"Execution", L"Starts a program with PowerShell (Start-Process)" },
    { L"invoke-expression", M_STRING, SEV_HIGH, L"Execution", L"Runs PowerShell code from a string (Invoke-Expression)" },
    { L"iex(", M_STRING, SEV_HIGH, L"Execution", L"Runs PowerShell code from a string (IEX)" },
    { L"invoke-webrequest", M_STRING, SEV_HIGH, L"Download", L"Downloads with PowerShell (Invoke-WebRequest)" },
    { L"start-bitstransfer", M_STRING, SEV_HIGH, L"Download", L"Downloads with BITS (Start-BitsTransfer)" },
    { L"frombase64string", M_STRING, SEV_MEDIUM, L"Obfuscation", L"Decodes Base64 in PowerShell" },
    { L"$env:public", M_STRING, SEV_MEDIUM, L"File system", L"Uses the Public folder (a common place to drop files)" },
    { L"%public%", M_STRING, SEV_MEDIUM, L"File system", L"Uses the Public folder (a common place to drop files)" },
    { L"/v:on", M_STRING, SEV_MEDIUM, L"Obfuscation", L"cmd.exe delayed expansion (/V:ON): text rebuilt while running" },
};

const wchar_t* kAutoExec[] = {
    L"AutoOpen", L"AutoExec", L"AutoNew", L"AutoClose", L"AutoExit", L"Auto_Open", L"Auto_Close", L"Auto_Exec",
    L"Document_Open", L"Document_Close", L"Document_New", L"DocumentOpen", L"DocumentBeforeClose",
    L"Workbook_Open", L"Workbook_Activate", L"Workbook_BeforeClose", L"Workbook_Deactivate", L"Workbook_WindowActivate",
    L"Document_ContentControlOnEnter", L"InkPicture1_Painted", L"Frame1_Layout", L"MultiPage1_Layout",
    L"Presentation_Open", L"App_DocumentOpen", nullptr };

bool IEq(const std::wstring& a, const wchar_t* b) { return !_wcsicmp(a.c_str(), b); }
std::wstring Lower(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }
bool ContainsI(const std::wstring& hay, const wchar_t* needleLower) { return Lower(hay).find(needleLower) != std::wstring::npos; }

bool IsAutoExec(const std::wstring& name) {
    for (int i = 0; kAutoExec[i]; i++) if (IEq(name, kAutoExec[i])) return true;
    return false;
}

// Splits one logical VBA line into identifiers and string literals (comments dropped).
void Tokenize(const std::wstring& t, std::vector<std::wstring>& ids, std::vector<std::wstring>& strs) {
    size_t i = 0, n = t.size();
    while (i < n) {
        wchar_t c = t[i];
        if (c == L'\'') return;
        if (c == L'"') {
            std::wstring s; i++;
            while (i < n) { if (t[i] == L'"') { if (i + 1 < n && t[i + 1] == L'"') { s += L'"'; i += 2; continue; } i++; break; } s += t[i++]; }
            strs.push_back(s); continue;
        }
        if (iswalpha(c) || c == L'_') {
            size_t s = i;
            while (i < n && (iswalnum(t[i]) || t[i] == L'_')) i++;
            std::wstring w = t.substr(s, i - s);
            if (IEq(w, L"Rem") && (i == n || t[i] == L' ')) return;
            ids.push_back(w); continue;
        }
        i++;
    }
}

struct Logical { std::wstring text; int line; };

std::vector<Logical> LogicalLines(const std::wstring& src) {
    std::vector<Logical> out;
    std::wstring cur; int start = 1, line = 1;
    bool cont = false;
    size_t i = 0;
    while (i <= src.size()) {
        if (i == src.size() || src[i] == L'\n' || src[i] == L'\r') {
            if (i < src.size() && src[i] == L'\r' && i + 1 < src.size() && src[i + 1] == L'\n') i++;
            std::wstring piece = cur; cur.clear();
            size_t e = piece.find_last_not_of(L" \t");
            bool more = e != std::wstring::npos && piece[e] == L'_' && e > 0 && piece[e - 1] == L' ';
            if (more) piece.erase(e);
            if (cont) out.back().text += L" " + piece; else out.push_back({ piece, start });
            cont = more;
            line++;
            if (!cont) start = line;
            i++;
            continue;
        }
        cur += src[i++];
    }
    return out;
}

void AddFinding(Analysis& a, Severity s, const std::wstring& cat, const std::wstring& title, const std::wstring& detail, const std::wstring& loc) {
    for (auto& f : a.findings)
        if (f.title == title && f.category == cat) {
            if (f.location.size() < 200 && f.location.find(loc) == std::wstring::npos) f.location += L"; " + loc;
            return;
        }
    a.findings.push_back({ s, cat, title, detail, loc });
}

void AddIoc(Analysis& a, const std::wstring& type, const std::wstring& v, const std::wstring& loc) {
    if (v.size() < 4 || v.size() > 400) return;
    std::wstring val = v;
    if (type == L"file")                                    // a path inside a JScript string literal has doubled backslashes
        for (size_t p = 1; (p = val.find(L"\\\\", p)) != std::wstring::npos;) val.erase(p, 1);
    for (auto& i : a.iocs) if (i.type == type && !_wcsicmp(i.value.c_str(), val.c_str())) return;
    if (a.iocs.size() < 500) a.iocs.push_back({ type, val, loc });
}

// ------------------------------------------------------------------ IOC scanning
bool BenignUrl(const std::wstring& u) {
    static const wchar_t* ok[] = { L"schemas.openxmlformats.org", L"schemas.microsoft.com", L"www.w3.org", L"purl.org",
        L"ns.adobe.com", L"schemas.xmlsoap.org", L"www.microsoft.com/office", L"office.microsoft.com", L"go.microsoft.com", L"dublincore.org",
        // certificate / revocation / content-provenance (C2PA) addresses found in signed images and files
        L"cv.iptc.org", L"trufo.ai", L"c2pa", L"ocsp.", L"crl.", L".crl", L".crt", L"digicert.com", L"verisign.com", L"globalsign.com", L"sectigo.com",
        L"comodoca.com", L"letsencrypt.org", L"pki.goog", L"usertrust.com", L"entrust.net", L"symcb.com", L"symcd.com", L"thawte.com", L"geotrust.com",
        L"godaddy.com/repository", L"microsoft.com/pki", nullptr };
    std::wstring l = Lower(u);
    for (int i = 0; ok[i]; i++) if (l.find(ok[i]) != std::wstring::npos) return true;
    return false;
}

void ScanText(Analysis& a, const std::wstring& t, const std::wstring& where, bool fileNames) {
    std::wstring l = Lower(t);
    // URLs
    for (const wchar_t* scheme : { L"http://", L"https://", L"ftp://" }) {
        for (size_t p = l.find(scheme); p != std::wstring::npos; p = l.find(scheme, p + 1)) {
            size_t e = p;
            while (e < t.size() && t[e] > 32 && !wcschr(L"\"'<>()[]{}|^`\\", t[e])) e++;
            std::wstring u = t.substr(p, e - p);
            std::wstring ul = Lower(u);
            size_t cut = std::wstring::npos;
            for (const wchar_t* sep : { L"@http", L",http", L";http", L"@ftp" }) { size_t q = ul.find(sep, 1); if (q < cut) cut = q; }
            if (cut != std::wstring::npos) u.erase(cut);
            while (!u.empty() && wcschr(L".,;:", u.back())) u.pop_back();
            if (u.size() > wcslen(scheme) + 3 && !BenignUrl(u)) AddIoc(a, L"url", u, where);
        }
    }
    // IPv4 addresses
    for (size_t p = 0; p < t.size(); p++) {
        if (!iswdigit(t[p]) || (p && (iswdigit(t[p - 1]) || t[p - 1] == L'.' || iswalpha(t[p - 1])))) continue;
        size_t q = p; int parts = 0; bool ok = true;
        while (parts < 4) {
            size_t s = q; unsigned v = 0;
            while (q < t.size() && iswdigit(t[q]) && q - s < 3) v = v * 10 + (t[q++] - L'0');
            if (q == s || v > 255 || (q < t.size() && iswdigit(t[q]))) { ok = false; break; }
            if (++parts < 4) { if (q < t.size() && t[q] == L'.') q++; else { ok = false; break; } }
        }
        if (!ok || parts != 4 || (q < t.size() && (t[q] == L'.' || iswalnum(t[q])))) continue;
        std::wstring ip = t.substr(p, q - p);
        bool verTxt = p >= 2 && t[p - 1] == L'/' && iswalpha(t[p - 2]);      // "Chrome/128.0.0.0"
        // assembly versions (11.0.0.0, 4.0.0.0) and certificate OIDs (2.5.4.7) are not addresses
        bool versionLike = (ip.size() > 4 && ip.compare(ip.size() - 4, 4, L".0.0") == 0) || ip.compare(0, 4, L"2.5.") == 0 || ip.compare(0, 6, L"1.3.6.") == 0;
        if (!verTxt && !versionLike && ip.compare(0, 2, L"0.") && ip != L"127.0.0.1" && ip != L"255.255.255.255") AddIoc(a, L"ip", ip, where);
        p = q;
    }
    // executable / script file names
    if (fileNames) {
        static const wchar_t* exts[] = { L".exe", L".dll", L".scr", L".bat", L".cmd", L".ps1", L".vbs", L".js", L".jse",
                                         L".hta", L".jar", L".lnk", L".msi", L".wsf", L".pif", nullptr };
        for (int k = 0; exts[k]; k++) {
            for (size_t p = l.find(exts[k]); p != std::wstring::npos; p = l.find(exts[k], p + 1)) {
                size_t e = p + wcslen(exts[k]);
                if (e < l.size() && iswalnum(l[e])) continue;
                size_t s = p;
                while (s > 0 && (iswalnum(t[s - 1]) || wcschr(L"_-.\\:/%$~", t[s - 1]))) s--;
                std::wstring f = t.substr(s, e - s);
                if (p - s >= 1 && f.find(L"://") == std::wstring::npos && f[0] != L'/') AddIoc(a, L"file", f, where);
            }
        }
    }
}

// Printable ASCII and UTF-16LE runs (>= 6 chars) of a binary blob, joined by newlines.
std::wstring BinaryStrings(const Bytes& d) {
    std::wstring out;
    size_t lim = d.size() < 8u * 1024 * 1024 ? d.size() : 8u * 1024 * 1024;
    for (size_t i = 0; i < lim;) {
        size_t s = i;
        while (i < lim && d[i] >= 32 && d[i] < 127) i++;
        if (i - s >= 6) { out.append(d.begin() + s, d.begin() + i); out += L'\n'; }
        if (i == s) i++;
    }
    for (size_t i = 0; i + 1 < lim;) {
        size_t s = i;
        while (i + 1 < lim && d[i + 1] == 0 && d[i] >= 32 && d[i] < 127) i += 2;
        if ((i - s) / 2 >= 6) { for (size_t k = s; k < i; k += 2) out += (wchar_t)d[k]; out += L'\n'; }
        if (i == s) i++;
    }
    return out;
}

// Attribute value of an XML start tag: any whitespace before the name, spaces around '=', single or double quotes.
std::wstring Attr(const std::wstring& elem, const wchar_t* name) {
    size_t nl = wcslen(name);
    for (size_t p = elem.find(name); p != std::wstring::npos; p = elem.find(name, p + 1)) {
        if (p == 0 || !iswspace(elem[p - 1])) continue;
        size_t q = p + nl;
        while (q < elem.size() && iswspace(elem[q])) q++;
        if (q >= elem.size() || elem[q] != L'=') continue;
        q++;
        while (q < elem.size() && iswspace(elem[q])) q++;
        if (q >= elem.size() || (elem[q] != L'"' && elem[q] != L'\'')) continue;
        wchar_t quote = elem[q++];
        size_t e = elem.find(quote, q);
        return e == std::wstring::npos ? L"" : elem.substr(q, e - q);
    }
    return L"";
}

std::wstring ShortPath(const Document& d, int id) {
    const std::wstring& p = d.Get(id).path;
    size_t s = p.find(L'/');
    return s == std::wstring::npos ? p : p.substr(s + 1);
}
} // namespace

// ------------------------------------------------------------------ main analysis
void Analyze(const Document& doc, Analysis& a) {
    a = Analysis();
    const Node& root = doc.Get(0);
    a.filePath = doc.FileName();
    a.fileName = root.name;
    a.format = doc.Format();
    a.fileSize = root.data.size();
    HashBytes(L"MD5", root.data.data(), root.data.size(), a.md5);
    HashBytes(L"SHA1", root.data.data(), root.data.size(), a.sha1);
    HashBytes(L"SHA256", root.data.data(), root.data.size(), a.sha256);

    const auto& N = doc.Nodes();
    for (size_t i = 0; i < N.size(); i++) {
        const Node& n = N[i];
        switch (n.kind) {
        case NK_STREAM: a.streams++; break;
        case NK_STORAGE: a.storages++; break;
        case NK_PART: a.parts++; break;
        case NK_VBA: a.macros++; a.modules.push_back((int)i); break;
        case NK_XLM: a.macros++; a.xlmSheets.push_back((int)i); break;
        case NK_PAYLOAD: case NK_OBJECT: a.objects++; break;
        default: break;
        }
        if (n.hasData && i > 0) {
            NodeHash h{ (int)i, L"" };
            HashBytes(L"SHA256", n.data.data(), n.data.size(), h.sha256);
            a.hashes.push_back(h);
        }
    }

    // ---- VBA: procedures, calls, keywords
    std::map<std::wstring, std::wstring> declAlias;          // declared (renamed) name -> real API name
    std::vector<std::wstring> renamed;
    std::wstring renamedMod;
    struct Body { int proc; std::vector<std::wstring> ids, strs; std::vector<int> lines; };
    std::vector<Body> bodies;
    for (int m : a.modules) {
        const Node& mod = doc.Get(m);
        std::wstring mname = mod.name;
        int cur = -1;
        Body outside{ -1 };
        for (const Logical& L : LogicalLines(mod.text)) {
            std::vector<std::wstring> ids, strs;
            Tokenize(L.text, ids, strs);
            if (ids.empty() && strs.empty()) continue;
            if (IEq(ids.empty() ? L"" : ids[0], L"Attribute")) continue;
            size_t k = 0;
            while (k < ids.size() && (IEq(ids[k], L"Public") || IEq(ids[k], L"Private") || IEq(ids[k], L"Friend") || IEq(ids[k], L"Static"))) k++;
            bool isDeclare = k < ids.size() && IEq(ids[k], L"Declare");
            if (cur < 0 && !isDeclare && k + 1 < ids.size() && (IEq(ids[k], L"Sub") || IEq(ids[k], L"Function") || IEq(ids[k], L"Property"))) {
                VbaProc p;
                p.module = m; p.kind = ids[k]; p.line = L.line;
                size_t nameAt = k + 1;
                if (IEq(ids[k], L"Property") && nameAt + 1 < ids.size()) { p.kind = L"Property " + ids[nameAt]; nameAt++; }
                p.name = ids[nameAt];
                p.autoExec = IsAutoExec(p.name);
                a.procs.push_back(p);
                cur = (int)a.procs.size() - 1;
                bodies.push_back({ cur });
                continue;
            }
            if (cur >= 0 && ids.size() >= 2 && IEq(ids[0], L"End") && (IEq(ids[1], L"Sub") || IEq(ids[1], L"Function") || IEq(ids[1], L"Property"))) {
                a.procs[cur].endLine = L.line;
                cur = -1;
                continue;
            }
            Body& b = cur >= 0 ? bodies.back() : outside;
            b.ids.insert(b.ids.end(), ids.begin(), ids.end());
            b.strs.insert(b.strs.end(), strs.begin(), strs.end());
            b.lines.insert(b.lines.end(), ids.size() + strs.size(), L.line);
            if (isDeclare) {
                std::wstring fn = k + 2 < ids.size() ? ids[k + 2] : L"?";
                if (k + 1 < ids.size() && (IEq(ids[k + 1], L"PtrSafe")) && k + 3 < ids.size()) fn = ids[k + 3];
                AddFinding(a, SEV_MEDIUM, L"Win32 API", L"Declares Windows API: " + fn, L"API function imported into VBA", mname + L" line " + std::to_wstring(L.line));
                for (size_t q = k; q < ids.size(); q++)                   // Declare Function Harmless Lib "kernel32" Alias "CreateRemoteThread"
                    if (IEq(ids[q], L"Alias") && strs.size() >= 2 && strs[1].size() > 2 && strs[1][0] != L'#') {
                        declAlias[Lower(fn)] = strs[1];
                        if (!IEq(fn, strs[1].c_str()) && std::find(renamed.begin(), renamed.end(), fn + L" = " + strs[1]) == renamed.end()) { renamed.push_back(fn + L" = " + strs[1]); renamedMod = mname; }
                        break;
                    }
            }
        }
        if (cur >= 0) a.procs[cur].endLine = 0;
        // Module-level code still counts for keyword findings.
        outside.proc = -1;
        bodies.push_back(outside);
        bodies.back().proc = -2 - m;          // marks "outside any procedure" of module m
    }

    for (auto& b : bodies) {
        int modId = b.proc >= 0 ? a.procs[b.proc].module : -2 - b.proc;
        std::wstring mname = doc.Get(modId).name;
        std::vector<uint8_t> hit(sizeof(kKw) / sizeof(kKw[0]), 0);
        for (size_t t = 0; t < b.ids.size() + b.strs.size(); t++) {
            bool isStr = t >= b.ids.size();
            std::wstring tokBuf = isStr ? b.strs[t - b.ids.size()] : b.ids[t];
            if (!isStr) { auto al = declAlias.find(Lower(tokBuf)); if (al != declAlias.end()) tokBuf = al->second; }   // call through a renamed Declare
            const std::wstring& tok = tokBuf;
            int line = t < b.lines.size() ? b.lines[t] : 0;
            if (!isStr && b.proc >= 0) {
                for (size_t p = 0; p < a.procs.size(); p++)
                    if ((int)p != b.proc && IEq(tok, a.procs[p].name.c_str())) {
                        auto& c = a.procs[b.proc].calls;
                        if (std::find(c.begin(), c.end(), (int)p) == c.end()) c.push_back((int)p);
                    }
            }
            for (size_t k = 0; k < hit.size(); k++) {
                const Kw& kw = kKw[k];
                bool m = false;
                if (kw.m == M_IDENT && !isStr) m = IEq(tok, kw.word);
                else if (kw.m == M_IDENT_SUB && !isStr) m = ContainsI(tok, Lower(kw.word).c_str());
                else if (kw.m == M_STRING && isStr) m = ContainsI(tok, kw.word);
                if (!m) continue;
                std::wstring loc = mname + L" line " + std::to_wstring(line);
                if (!hit[k]) {
                    hit[k] = 1;
                    std::wstring label = kw.m == M_STRING ? L"\"" + std::wstring(kw.word) + L"\"" : std::wstring(kw.word);
                    if (b.proc >= 0) a.procs[b.proc].apis.push_back(label);
                }
                if (wcscmp(kw.word, L"Declare")) AddFinding(a, kw.sev, kw.cat, kw.desc, std::wstring(L"keyword: ") + kw.word, loc);
            }
        }
        for (auto& s : b.strs) ScanText(a, s, mname, true);
    }


    // ---- shellcode kept as a list of numbers: Array(-4, -24, -119, ...) written into another process
    if (!renamed.empty()) {
        std::wstring list;
        for (size_t i = 0; i < renamed.size() && i < 6; i++) list += (i ? L", " : L"") + renamed[i];
        AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Windows API functions declared under harmless-looking names", L"Alias hides the real function: " + list,
                   renamedMod);
        bool cp = false, va = false, wp = false, rt = false;
        for (auto& r : renamed) {
            std::wstring l = Lower(r);
            cp |= l.find(L"createprocess") != std::wstring::npos; va |= l.find(L"virtualalloc") != std::wstring::npos;
            wp |= l.find(L"writeprocessmemory") != std::wstring::npos; rt |= l.find(L"createremotethread") != std::wstring::npos;
        }
        if (cp && va && wp && rt)
            AddFinding(a, SEV_HIGH, L"Injection", L"Starts a new process and injects code into it (CreateProcess, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread)",
                       L"Classic process injection: the macro writes its shellcode into a fresh, suspended process and starts a thread there, so the code runs inside a trusted program", renamedMod);
    }
    for (int m : a.modules) {
        const Node& mod = doc.Get(m);
        for (const Logical& L : LogicalLines(mod.text)) {
            size_t ap = 0;
            while ((ap = L.text.find(L"Array(", ap)) != std::wstring::npos) {
                size_t q = ap + 6;
                ap = q;
                Bytes sc;
                bool ok = true;
                while (q < L.text.size() && L.text[q] != L')') {
                    while (q < L.text.size() && (L.text[q] == L' ' || L.text[q] == L',' || L.text[q] == L'\t')) q++;
                    size_t st = q;
                    if (q < L.text.size() && L.text[q] == L'-') q++;
                    while (q < L.text.size() && iswdigit(L.text[q])) q++;
                    if (q == st || (q == st + 1 && L.text[st] == L'-')) { ok = L.text[q < L.text.size() ? q : 0] == L')' && !sc.empty(); break; }
                    int v = _wtoi(L.text.substr(st, q - st).c_str());
                    if (v < -128 || v > 255) { ok = false; break; }
                    sc.push_back((uint8_t)(v & 0xFF));
                }
                if (!ok || sc.size() < 48) continue;
                std::wstring where = mod.name + L" line " + std::to_wstring(L.line);
                bool cld = sc.size() > 2 && sc[0] == 0xFC && (sc[1] == 0xE8 || sc[1] == 0xEB || sc[1] == 0x60 || sc[1] == 0x48);
                std::wstring kind = cld ? L"it starts with the classic position-independent stager prologue (cld; call)" : L"raw machine code";
                AddFinding(a, SEV_HIGH, L"Injection", L"Shellcode stored as a list of " + std::to_wstring(sc.size()) + L" numbers in the macro",
                           L"Negative numbers are signed bytes; " + kind + L". OleViewer read the bytes - nothing was run", where);
                // text inside the code
                std::vector<std::string> asc;
                std::string cur;
                for (size_t i = 0; i <= sc.size(); i++) {
                    if (i < sc.size() && sc[i] >= 0x20 && sc[i] < 0x7F) cur += (char)sc[i];
                    else { if (cur.size() >= 5) asc.push_back(cur); cur.clear(); }
                }
                auto W = [](const std::string& x) { return std::wstring(x.begin(), x.end()); };
                // Windows functions found through their ror13 hash (Metasploit/Cobalt Strike block_api)
                static const struct { uint32_t h; const wchar_t* n; } kHash[] = {
                    { 0x0726774C, L"LoadLibraryA" }, { 0xA779563A, L"InternetOpenA" }, { 0xC69F8957, L"InternetConnectA" },
                    { 0x3B2E55EB, L"HttpOpenRequestA" }, { 0x7B18062D, L"HttpSendRequestA" }, { 0x869E4675, L"InternetSetOptionA" },
                    { 0xE2899612, L"InternetReadFile" }, { 0xE553A458, L"VirtualAlloc" }, { 0x56A2B5F0, L"ExitProcess" },
                    { 0x5DE2C5AA, L"InternetErrorDlg" }, { 0x315E2145, L"GetDesktopWindow" }, { 0x60E0CEEF, L"CreateThread" },
                    { 0x6174A599, L"connect" }, { 0xE0DF0FEA, L"WSASocketA" }, { 0x006B8029, L"WSAStartup" }, { 0xFF38E9B7, L"closesocket" } };
                std::vector<std::wstring> apis;
                for (size_t i = 0; i + 5 <= sc.size(); i++)
                    if (sc[i] == 0x68) {
                        uint32_t v = sc[i + 1] | sc[i + 2] << 8 | sc[i + 3] << 16 | (uint32_t)sc[i + 4] << 24;
                        for (auto& h : kHash) if (h.h == v && std::find(apis.begin(), apis.end(), h.n) == apis.end()) apis.push_back(h.n);
                    }
                // port and TLS flag next to InternetConnectA / HttpOpenRequestA
                int port = -1; bool tls = false, haveReq = false;
                for (size_t i = 5; i + 7 <= sc.size(); i++) {
                    if (sc[i] == 0x53 && sc[i + 1] == 0x50 && sc[i + 2] == 0x68 && sc[i + 3] == 0x57 && sc[i + 4] == 0x89 && sc[i + 5] == 0x9F && sc[i + 6] == 0xC6 && sc[i - 5] == 0x68)
                        port = sc[i - 4] | sc[i - 3] << 8;
                    if (i >= 11 && sc[i] == 0x68 && sc[i + 1] == 0xEB && sc[i + 2] == 0x55 && sc[i + 3] == 0x2E && sc[i + 4] == 0x3B && sc[i - 11] == 0x68) {
                        uint32_t fl = sc[i - 10] | sc[i - 9] << 8 | sc[i - 8] << 16 | (uint32_t)sc[i - 7] << 24;
                        tls = (fl & 0x00800000) != 0; haveReq = true;
                    }
                }
                std::wstring host, uri, ua;
                for (auto& t : asc) {
                    if (t.compare(0, 11, "User-Agent:") == 0) ua = W(t.substr(11)), ua.erase(0, ua.find_first_not_of(L' '));
                    else if (t[0] == '/' && t.size() >= 4 && t.size() <= 80 && t.find(' ') == std::string::npos && uri.empty()) uri = W(t);
                    else if (host.empty() && t.size() >= 7 && t.size() <= 80 && t.find(' ') == std::string::npos && t.find('.') != std::string::npos &&
                             t.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-") == std::string::npos &&
                             t.compare(0, 4, "wini") != 0) host = W(t);
                }
                if (!host.empty() && (!apis.empty() || haveReq)) {
                    std::wstring url = std::wstring(tls ? L"https://" : L"http://") + host + (port > 0 && port != (tls ? 443 : 80) ? L":" + std::to_wstring(port) : L"") + uri;
                    std::wstring d = L"Downloads and runs the next stage from " + url;
                    if (!ua.empty()) d += L" (User-Agent: " + ua.substr(0, 90) + L")";
                    AddFinding(a, SEV_HIGH, L"Download", L"Shellcode is a network stager that contacts " + host + (port > 0 ? L":" + std::to_wstring(port) : L""), d, where);
                    bool ipHost = host.find_first_not_of(L"0123456789.") == std::wstring::npos;
                    AddIoc(a, ipHost ? L"ip" : L"domain", host, where);
                    AddIoc(a, L"url", url, where);
                    if (!uri.empty()) {
                        unsigned sum = 0;
                        for (size_t i = 1; i < uri.size(); i++) sum += uri[i];
                        if (uri.size() == 5 && (sum & 0xFF) == 92)
                            AddFinding(a, SEV_HIGH, L"Malware family", L"Staging address matches the Cobalt Strike / Metasploit convention (32-bit payload)",
                                       L"The 4-letter path " + uri + L" adds up to 92 (checksum8); such a path makes the server hand out its 32-bit beacon", where);
                        else if (uri.size() == 5 && (sum & 0xFF) == 93)
                            AddFinding(a, SEV_HIGH, L"Malware family", L"Staging address matches the Cobalt Strike / Metasploit convention (64-bit payload)",
                                       L"The 4-letter path " + uri + L" adds up to 93 (checksum8)", where);
                    }
                    std::wstring al;
                    for (size_t i = 0; i < apis.size(); i++) al += (i ? L", " : L"") + apis[i];
                    AddFinding(a, SEV_MEDIUM, L"Injection", L"Shellcode finds Windows functions by hash instead of by name", al, where);
                }
                for (auto& t : asc) ScanText(a, W(t), where, true);
            }
        }
    }

    for (auto& p : a.procs)
        if (p.autoExec)
            AddFinding(a, SEV_HIGH, L"Auto-execution", L"Macro runs automatically: " + p.name,
                       L"Entry point executed when the document is opened/closed", doc.Get(p.module).name + L" line " + std::to_wstring(p.line));
    if (!a.modules.empty())
        AddFinding(a, SEV_LOW, L"Macros", L"Document contains VBA macros (" + std::to_wstring(a.modules.size()) + L" module(s))",
                   L"Source code decompressed from the VBA project", ShortPath(doc, doc.Get(a.modules[0]).parent));

    // ---- de-obfuscation: decoded commands feed findings and IOCs
    Deobfuscate(doc, a.modules, a.deobf);
    const Deobf& D = a.deobf;
    auto scanDecoded = [&](const std::wstring& text, const std::wstring& loc) {
        ScanText(a, text, loc, true);
        std::wstring l = Lower(text);
        for (auto& kw : kKw)
            if (kw.m == M_STRING && l.find(kw.word) != std::wstring::npos)
                AddFinding(a, kw.sev, kw.cat, kw.desc, std::wstring(L"keyword: ") + kw.word + L" (found after decoding)", loc);
    };
    for (auto& c : D.chains) {
        std::wstring loc = L"decoded command, " + doc.Get(c.module).name + L" line " + std::to_wstring(c.line);
        bool carets = false, forIdx = false, psEnc = false;
        std::wstring all;
        for (auto& ly : c.layers) {
            if (ly.title.find(L"^ escape") != std::wstring::npos) carets = true;
            if (ly.title.find(L"FOR loop") != std::wstring::npos) forIdx = true;
            if (ly.title.find(L"EncodedCommand") != std::wstring::npos) psEnc = true;
            scanDecoded(ly.text, loc);
            all += Lower(ly.text) + L"\n";
        }
        for (auto& ly : c.layers) {
            if (ly.title.find(L"Substitution cipher") == std::wstring::npos) continue;
            std::wstring l = Lower(ly.text);
            if (l.compare(0, 4, L"http") == 0)
                AddFinding(a, SEV_HIGH, L"Download", L"Hidden download address decoded: " + ly.text.substr(0, 120),
                           L"The macro hides this URL with a character-swap cipher; OleViewer decoded it without running anything", loc);
            else
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Text hidden with a character-swap (substitution) cipher: " + ly.text.substr(0, 80),
                           L"Decoded by reading the macro's own lookup alphabets", loc);
        }
        if (c.pieces >= 10)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Command assembled from " + std::to_wstring(c.pieces) + L" small string pieces",
                       L"The text only exists while the macro runs; OleViewer joined the pieces without running it", loc);
        if (carets) AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Command hidden with ^ escape characters (cmd.exe)", L"Carets split the keywords so text searches miss them", loc);
        if (forIdx) AddFinding(a, SEV_HIGH, L"Obfuscation", L"Command scrambled and rebuilt character by character (cmd /V:ON FOR loop)",
                               L"A FOR loop picks each character from a scrambled alphabet by its position", loc);
        if (psEnc) AddFinding(a, SEV_HIGH, L"Execution", L"Runs Base64-encoded PowerShell (-EncodedCommand)", L"The PowerShell script is hidden in Base64", loc);
        bool dl = false, run = false;
        for (const wchar_t* k : { L"downloadfile", L"downloadstring", L"invoke-webrequest", L"start-bitstransfer", L"urldownloadtofile", L"xmlhttp", L"bitsadmin", L"certutil" })
            if (all.find(k) != std::wstring::npos) dl = true;
        for (const wchar_t* k : { L"invoke-item", L"start-process", L"invoke-expression", L"iex", L"shellexecute", L".run(", L"rundll32", L"regsvr32" })
            if (all.find(k) != std::wstring::npos) run = true;
        if (dl && all.find(L".exe") != std::wstring::npos)
            AddFinding(a, SEV_HIGH, L"Download", L"Downloads an executable (.exe) and saves it to disk", L"Found in the decoded command", loc);
        if (dl && run) AddFinding(a, SEV_HIGH, L"Execution", L"Starts the file it downloaded", L"Found in the decoded command", loc);
    }
    for (auto& s : D.strings) scanDecoded(s.value, L"decoded string, " + doc.Get(s.module).name + L" line " + std::to_wstring(s.line));
    if (!a.modules.empty()) {
        std::wstring proj = ShortPath(doc, doc.Get(a.modules[0]).parent);
        if (D.junkLines >= 10)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Junk code padding: " + std::to_wstring(D.junkLines) + L" lines that do nothing",
                       L"For example 'Error ...' statements hidden by On Error Resume Next, or values that are never used (View > Hide junk lines)", proj);
        if (!D.rename.empty())
            AddFinding(a, SEV_LOW, L"Obfuscation", L"Random-looking names: " + std::to_wstring(D.randomNames) + L" of " + std::to_wstring(D.names) + L" procedures and variables",
                       L"Names are scrambled to hide what the code does (View > Readable names)", proj);
        if (D.builders.size() >= 3)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Text split across " + std::to_wstring(D.builders.size()) + L" string-building functions",
                       L"Each function returns a piece of a hidden text", proj);
    }

    // ---- Excel 4.0 (XLM) macros and workbook protection
    for (size_t bi = 0; bi < doc.BookCount(); bi++) {
        const XlmBook& B = *doc.BookAt(bi);
        int wb = -1;
        for (size_t i = 0; i < N.size(); i++) if (N[i].xlmBook == (int)bi && N[i].kind == NK_STREAM) { wb = (int)i; break; }
        std::wstring wloc = wb >= 0 ? ShortPath(doc, wb) : L"Workbook";
        if (B.encrypted && B.decrypted)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Workbook is encrypted with Excel's built-in default password (VelvetSweatshop)",
                       L"It opens without asking for a password, but the encryption hides its content from many scanners. OleViewer decrypted it: " + B.encryption, wloc);
        else if (B.encrypted)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Workbook is password-protected: its sheets and macros cannot be read", B.encryption, wloc);
        auto sheetLoc = [&](int s) -> std::wstring {
            for (int x : a.xlmSheets) if (N[x].xlmBook == (int)bi && N[x].xlmSheet == s) return ShortPath(doc, x);
            return wloc;
        };
        for (size_t s = 0; s < B.sheets.size(); s++) {
            const XlmSheet& sh = B.sheets[s];
            if (sh.type == 1) {
                AddFinding(a, SEV_MEDIUM, L"Macros", L"Contains an Excel 4.0 (XLM) macro sheet: " + sh.name,
                           L"Old-style macros stored as cell formulas; today they are rarely used except by malware (" + std::to_wstring(sh.formulas) + L" formulas)", sheetLoc((int)s));
                if (sh.vis)
                    AddFinding(a, SEV_HIGH, L"Obfuscation", L"Excel 4.0 macro sheet \"" + sh.name + L"\" is " + XlmVisibility(sh.vis),
                               sh.vis == 2 ? L"Very hidden sheets cannot be shown from Excel's menus" : L"The macros are hidden from the person opening the file", sheetLoc((int)s));
            } else if (sh.vis)
                AddFinding(a, sh.vis == 2 ? SEV_MEDIUM : SEV_LOW, L"Obfuscation", L"Worksheet \"" + sh.name + L"\" is " + XlmVisibility(sh.vis), L"", wloc);
        }
        for (auto& nm : B.names) {
            if (!nm.f || !XlmIsAutoName(nm.name)) continue;
            std::wstring target = nm.f->k == XNode::REF ? XlmRef(B, nm.f->sheet, nm.f->row, nm.f->col, -1) : L"?";
            AddFinding(a, SEV_HIGH, L"Auto-execution", L"Macro runs automatically: " + nm.name + L" -> " + target,
                       L"Excel runs this Excel 4.0 macro when the workbook is " + std::wstring(XlmIsAutoName(nm.name, nullptr) && !_wcsnicmp(nm.name.c_str(), L"auto_close", 10) ? L"closed" : L"opened"),
                       nm.f->k == XNode::REF && nm.f->sheet >= 0 ? sheetLoc(nm.f->sheet) : wloc);
        }
        // functions used in macro sheets
        struct Use { int count = 0; int sheet = -1; int row = 0, col = 0; };
        std::map<std::wstring, Use> used;
        std::function<void(const XPtr&, int, int, int)> walk = [&](const XPtr& x, int s, int r, int c) {
            if (!x) return;
            if (x->k == XNode::FUNC) { Use& u = used[x->s]; if (!u.count++) { u.sheet = s; u.row = r; u.col = c; } }
            for (auto& k : x->a) walk(k, s, r, c);
        };
        for (size_t s = 0; s < B.sheets.size(); s++)
            if (B.sheets[s].type == 1) for (auto& c : B.sheets[s].cells) if (c.second.formula) walk(c.second.f, (int)s, c.second.row, c.second.col);
        static const struct { const wchar_t* f; Severity sev; const wchar_t* cat; const wchar_t* title; } kXlm[] = {
            { L"EXEC", SEV_HIGH, L"Execution", L"Runs a program (Excel 4.0 EXEC)" },
            { L"CALL", SEV_HIGH, L"Execution", L"Calls Windows DLL functions directly (Excel 4.0 CALL)" },
            { L"REGISTER", SEV_HIGH, L"Execution", L"Prepares Windows DLL functions to be called (Excel 4.0 REGISTER)" },
            { L"REGISTER.ID", SEV_HIGH, L"Execution", L"Prepares Windows DLL functions to be called (Excel 4.0 REGISTER.ID)" },
            { L"EXECUTE", SEV_MEDIUM, L"Execution", L"Sends commands to another program over DDE" },
            { L"INITIATE", SEV_MEDIUM, L"Execution", L"Opens a DDE channel to another program" },
            { L"FORMULA", SEV_MEDIUM, L"Obfuscation", L"Writes new formulas while running (code that builds code)" },
            { L"FORMULA.FILL", SEV_MEDIUM, L"Obfuscation", L"Writes new formulas while running (code that builds code)" },
            { L"EVALUATE", SEV_MEDIUM, L"Obfuscation", L"Runs text as a formula (EVALUATE)" },
            { L"FOPEN", SEV_MEDIUM, L"File system", L"Creates or opens files (Excel 4.0 FOPEN)" },
            { L"FWRITE", SEV_MEDIUM, L"File system", L"Writes files (Excel 4.0 FWRITE)" },
            { L"FWRITELN", SEV_MEDIUM, L"File system", L"Writes files (Excel 4.0 FWRITELN)" },
            { L"FILE.DELETE", SEV_MEDIUM, L"File system", L"Deletes files" },
            { L"GET.WORKSPACE", SEV_MEDIUM, L"Anti-analysis", L"Checks its environment (GET.WORKSPACE - common sandbox detection)" },
            { L"GET.WINDOW", SEV_LOW, L"Anti-analysis", L"Checks window settings (GET.WINDOW)" },
            { L"GET.DOCUMENT", SEV_LOW, L"Anti-analysis", L"Reads facts about the workbook (GET.DOCUMENT)" },
            { L"GET.CELL", SEV_LOW, L"Anti-analysis", L"Reads cell formatting (GET.CELL)" },
            { L"ON.TIME", SEV_MEDIUM, L"Execution", L"Schedules a macro to run later (ON.TIME)" },
            { L"WORKBOOK.HIDE", SEV_MEDIUM, L"Obfuscation", L"Hides sheets while running" },
            { L"ERROR", SEV_LOW, L"Obfuscation", L"Turns off macro error messages" },
            { L"ALERT", SEV_LOW, L"Social engineering", L"Shows a message box (often a fake error)" },
        };
        for (auto& k : kXlm) {
            auto u = used.find(k.f);
            if (u == used.end()) continue;
            AddFinding(a, k.sev, k.cat, k.title, L"used " + std::to_wstring(u->second.count) + L" time(s), first at " +
                       XlmRef(B, u->second.sheet, u->second.row, u->second.col, -1), sheetLoc(u->second.sheet));
        }
        auto ch = used.find(L"CHAR");
        if (ch != used.end())
            AddFinding(a, ch->second.count >= 10 ? SEV_MEDIUM : SEV_LOW, L"Obfuscation", L"Builds text from character codes (CHAR) in " + std::to_wstring(ch->second.count) + L" place(s)",
                       L"Hides words such as program names and addresses", sheetLoc(ch->second.sheet));
    }

    // address stored inside an embedded object (an OLE link keeps its URL in a UTF-16 string), parts of nested Office files excluded
    std::function<std::wstring(int)> objUrl = [&](int id) -> std::wstring {
        const Node& nd = doc.Get(id);
        if (nd.kind == NK_PART) return L"";
        if (nd.hasData && nd.data.size() < (1u << 20)) {
            const Bytes& b = nd.data;
            for (size_t p = 0; p + 16 < b.size(); p++) {
                if ((b[p] | 0x20) != 'h' || b[p + 1] != 0 || (b[p + 2] | 0x20) != 't' || b[p + 3] != 0 || (b[p + 4] | 0x20) != 't' || b[p + 5] != 0 || (b[p + 6] | 0x20) != 'p' || b[p + 7] != 0) continue;
                std::wstring u;
                for (size_t q = p; q + 1 < b.size() && u.size() < 400; q += 2) { wchar_t c = (wchar_t)(b[q] | (b[q + 1] << 8)); if (c <= 32 || c > 126) break; u += c; }
                if (u.find(L"://") != std::wstring::npos) return u;
            }
        }
        for (int c : nd.children) { std::wstring u = objUrl(c); if (!u.empty()) return u; }
        return L"";
    };
    auto catcher = [](const std::wstring& u) {
        static const wchar_t* k[] = { L"webhook.site", L"requestbin", L"pipedream", L"canarytokens", L"interact.sh", L"oast.", L"burpcollaborator", L"ngrok", L"requestcatcher", L"beeceptor", L"hookbin" };
        std::wstring l = Lower(u);
        for (auto s : k) if (l.find(s) != std::wstring::npos) return true;
        return false;
    };
    // ---- RTF: junk, embedded objects and the tricks that hide them
    for (auto& rd : doc.Rtfs()) {
        const RtfInfo& R = *rd.info;
        std::wstring rloc = rd.node > 0 ? ShortPath(doc, rd.node) : a.fileName;
        if (!R.header.empty() && R.header != "rtf")
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"RTF header is malformed: {\\" + Widen(R.header, CP_ACP) + L" instead of {\\rtf1",
                       L"Word still opens the file, but many scanners do not treat it as RTF", rloc);
        if (R.longWords >= 3 || R.junkGroups >= 1 || R.highBytes >= 32)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"RTF is padded with junk to confuse scanners",
                       std::to_wstring(R.longWords) + L" random control words, " + std::to_wstring(R.junkGroups) + L" junk groups, " +
                       std::to_wstring(R.highBytes) + L" stray binary bytes", rloc);
        for (const RtfObject& o : R.objects) {
            std::wstring where = o.node >= 0 ? ShortPath(doc, o.node) : rloc;
            std::wstring cls = Widen(o.ole.cls, CP_ACP);
            std::string known = Ole1KnownClass(o.ole.cls);
            std::wstring kc = Widen(known.empty() ? o.ole.cls : known, CP_ACP);
            if (!o.ole.ok)
                AddFinding(a, SEV_MEDIUM, L"Embedded object", L"RTF embedded object that is not a valid OLE1 object",
                           std::to_wstring(o.data.size()) + L" bytes of object data", where);
            else if (!_strnicmp(o.ole.cls.c_str(), "Equation", 8) && [&]() {
                         // is the Equation Native data a real equation stream? If not, say so instead of implying an exploit
                         int bad = -1; bool good = false;
                         for (size_t k = 1; k < N.size(); k++) {
                             if (N[k].name.compare(0, 15, L"Equation Native") || !N[k].hasData) continue;
                             bool in = false;
                             for (int p = (int)k; p >= 0 && !in; p = doc.Get(p).parent) in = p == o.node;
                             if (!in) continue;
                             EqnExploit tmpE;
                             if (EqnLooksValid(N[k].data.data(), N[k].data.size()) || EqnFind(N[k].data.data(), N[k].data.size(), tmpE)) good = true; else bad = (int)k;
                         }
                         if (good || bad < 0) return false;
                         const Bytes& bd = N[bad].data;
                         size_t cnt[256] = {}; for (uint8_t ch : bd) cnt[ch]++;
                         double ent = 0; for (size_t c2 : cnt) if (c2) { double q = (double)c2 / bd.size(); ent -= q * log2(q); }
                         wchar_t eb[64]; swprintf(eb, 64, L"%.1f", ent);
                         AddFinding(a, SEV_MEDIUM, L"Embedded object", L"Equation Editor object (" + kc + L") whose data is not a valid Equation stream",
                                    L"No Equation header or MTEF data (" + std::to_wstring(bd.size()) + L" bytes, entropy " + eb + L" of 8): garbled, encrypted or damaged. "
                                    L"No exploit can be shown; Equation Editor would most likely fail to load it", ShortPath(doc, bad));
                         if (ent > 7.3) AddFinding(a, SEV_LOW, L"Obfuscation", L"High-entropy data of unknown format", L"Looks encrypted or compressed; the format is not recognized", ShortPath(doc, bad));
                         return true; }())
                ;
            else if (!_strnicmp(o.ole.cls.c_str(), "Equation", 8))
                AddFinding(a, SEV_HIGH, L"Embedded object", L"Equation Editor object (" + kc + L") - the usual target of exploits CVE-2017-11882 / CVE-2018-0802",
                           L"Equation Editor (EQNEDT32.EXE) is old, unprotected code; Microsoft removed it in 2018", where);
            else if (known == "OLE2Link")
                AddFinding(a, SEV_HIGH, L"Embedded object", L"OLE2Link object - loads a remote document when opened (CVE-2017-0199)", o.ole.topic.empty() ? L"" : Widen(o.ole.topic, CP_ACP), where);
            else if (known == "htmlfile")
                AddFinding(a, SEV_HIGH, L"Embedded object", L"htmlfile object - runs HTML and script content", L"", where);
            else if (known == "Package")
                AddFinding(a, SEV_MEDIUM, L"Embedded object", L"Package object (a file dropped into the document)", L"", where);
            else if (!known.empty() && (known.find("Word.") == 0 || known.find("Excel.") == 0 || known.find("PowerPoint.") == 0))
                AddFinding(a, SEV_MEDIUM, L"Embedded object", L"Embedded Office document (" + kc + L")", L"It can carry its own macros or exploits", where);
            else if (o.node >= 0 && !objUrl(o.node).empty()) {
                std::wstring u = objUrl(o.node);
                AddFinding(a, SEV_HIGH, L"Network", L"OLE link object contacts " + u + L" when the document is opened",
                           catcher(u) ? L"The address belongs to a request-catcher service: it tells the sender when and from where the document was opened (tracking beacon)"
                                      : L"The object is a link, not embedded content: Word fetches the address", where);
                AddIoc(a, L"url", u, where);
                a.remoteSources++;
            }
            else
                AddFinding(a, SEV_MEDIUM, L"Embedded object", L"RTF embedded object (class " + cls + L")", L"", where);
            if (o.objupdate)
                AddFinding(a, SEV_HIGH, L"Auto-execution", L"Object loads automatically when the document opens (\\objupdate)",
                           L"Word starts the object's program without a click", where);
            if (o.ole.ok && !known.empty() && known != o.ole.cls)
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Object class name disguised as \"" + cls + L"\" (normally " + kc + L")",
                           L"Changing the letter case defeats simple signatures", where);
            if (o.ole.ok && !o.objclass.empty() && _stricmp(o.objclass.c_str(), o.ole.cls.c_str()))
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Declared class \"" + Widen(o.objclass, CP_ACP) + L"\" differs from the real class \"" + cls + L"\"", L"", where);
            if (o.ole.ok && (o.ole.version >> 16)) {
                wchar_t b[96]; swprintf(b, 96, L"OLE1 header has a junk version field (0x%08X, normally 0x00000501)", o.ole.version);
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", b, L"Word ignores the field; scanners that check it miss the object", where);
            }
            if (o.decoyGroups || o.binWords || o.escapes || o.strayDigits >= 8) {
                std::wstring d;
                auto add = [&](int n, const wchar_t* what) { if (n) d += (d.empty() ? L"" : L", ") + std::to_wstring(n) + what; };
                add(o.decoyGroups, L" groups that Word skips");
                add(o.strayDigits, L" decoy hex digits");
                add(o.binWords, L" \\bin runs");
                add(o.escapes, L" \\' escapes");
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Object data hidden with RTF tricks",
                           d + L" - tools that read every hex digit decode garbage", where);
            }
            if (o.padBytes >= 4096 && o.padBytes >= o.data.size() * 8)
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Object data padded with whitespace: " + std::to_wstring(o.padBytes / 1024) + L" KB between " + std::to_wstring(o.data.size() * 2) + L" hex digits",
                           L"Blank characters inflate the file and slow or break scanners; Word ignores them", where);
            if (o.skipText >= 256)
                AddFinding(a, SEV_LOW, L"Obfuscation", L"Decoy text inside groups that Word skips (" + std::to_wstring(o.skipText) + L" characters)",
                           L"Random letters and digits (\\bin or plain text) that make a naive hex decoder produce garbage", where);
            if (o.objupdateHidden)
                AddFinding(a, SEV_LOW, L"Obfuscation", L"\\objupdate is written inside the object data group",
                           L"Word normally ignores it there, so the object probably does not load automatically; scanners that read every control word report auto-execution", where);
            if (o.oddNibble) AddFinding(a, SEV_LOW, L"Obfuscation", L"Object data has an odd number of hex digits", L"", where);
            if (o.droppedNibbles)
                AddFinding(a, SEV_LOW, L"Obfuscation", L"Lone hex digits dropped when a group opens (" + std::to_wstring(o.droppedNibbles) + L"x)",
                           L"Word discards a half byte at '{'; tools that keep it shift the rest of the data by 4 bits and fail to open the object", where);
            {
                std::string kk = Ole1KnownClass(o.ole.cls);
                if (kk == "Package")
                    AddFinding(a, SEV_MEDIUM, L"Dropper", L"Package object: Word writes the file to a temporary folder when the document opens",
                               L"The file does not need to be clicked; another part of the document (or a script) can start it", where);
            }
            if (o.type == "objocx" && known != "" && known.find("Forms.") != 0 && known != "ShockwaveFlash.ShockwaveFlash")
                AddFinding(a, SEV_LOW, L"Obfuscation", L"Object declared as an ActiveX control (\\objocx) although its class is " + kc, L"", where);
            if (o.ole.ok && o.ole.format == 1 && !o.ole.topic.empty()) {
                std::wstring tp = Widen(o.ole.topic, CP_ACP);
                bool dav = ContainsI(tp, L"davwwwroot") || ContainsI(tp, L"@ssl") || ContainsI(tp, L"@80");
                AddFinding(a, SEV_HIGH, L"Download", L"Linked object loads its content from: " + tp,
                           tp.compare(0, 2, L"\\\\") == 0 ? (dav ? L"WebDAV share (UNC path): Word connects over HTTP/WebDAV, and Windows may also send the user's credentials (NTLM) to the server" : L"Network share (UNC path): Windows connects to the server and may send the user's credentials (NTLM)") : L"", where);
                ScanText(a, tp, where, true);
                if (tp.compare(0, 2, L"\\\\") == 0) AddIoc(a, L"url", tp, where);
                a.remoteSources++;
            }
        }
    }
    // ---- large hex blobs in RTF groups that Word ignores
    for (auto& rd : doc.Rtfs())
        for (auto& h : rd.info->hidden) {
            std::wstring where = h.node >= 0 ? ShortPath(doc, h.node) : a.fileName;
            AddFinding(a, SEV_LOW, L"Obfuscation", L"Hidden data in an ignored RTF group {\\*\\" + Widen(h.word, CP_ACP) + L"}: " + std::to_wstring(h.data.size()) + L" bytes",
                       L"Word skips the group, so it is padding or a place to hide a file; OleViewer shows it as an item", where);
            if (h.data.size() >= 512) {
                size_t cnt[256] = {}; for (uint8_t ch : h.data) cnt[ch]++;
                double ent = 0; for (size_t c2 : cnt) if (c2) { double q = (double)c2 / h.data.size(); ent -= q * log2(q); }
                if (ent > 7.3 && !Cfb::IsCfb(h.data.data(), h.data.size()) && !ZipIsZip(h.data.data(), h.data.size()))
                    AddFinding(a, SEV_LOW, L"Obfuscation", L"High-entropy data of unknown format", L"Looks encrypted or compressed; the format is not recognized", where);
            }
        }
    // ---- dropped scripts (JScript / VBScript) read statically
    for (auto& sf : D.scripts) {
        std::wstring where = ShortPath(doc, sf.node);
        if (sf.hidden) AddFinding(a, SEV_MEDIUM, L"Evasion", sf.language + L" starts its program in a hidden window", L"ShowWindow = 0 / window style 0", where);
        if (sf.wmi) AddFinding(a, SEV_MEDIUM, L"Evasion", sf.language + L" uses WMI (winmgmts) to start a process", L"Programs started through WMI are not children of the script host", where);
        if (sf.pieceNames) AddFinding(a, SEV_MEDIUM, L"Obfuscation", sf.language + L" builds COM object names from small string pieces", L"Hides names such as WScript.Shell from text searches", where);
        if (sf.eval) AddFinding(a, SEV_MEDIUM, L"Obfuscation", sf.language + L" runs text it builds (eval / Execute)", L"OleViewer evaluated the built text without running it", where);
        if (sf.signature) AddFinding(a, SEV_LOW, L"Evasion", sf.language + L" carries a code-signing block (// SIG //)",
                                     L"A signature block can be copied from another script to look trusted; OleViewer cannot confirm that it matches", where);
    }
    // ---- macro droppers that rebuild a file from Word document variables
    {
        size_t total = 0;
        for (auto& v : doc.DocVars()) total += v.value.size();
        for (auto& d : doc.VarDrops()) {
            std::wstring where = ShortPath(doc, d.varsNode);
            std::wstring mac = Lower(doc.Get(d.moduleNode).text);
            const Node& pn = doc.Get(d.payloadNode);
            AddFinding(a, SEV_HIGH, L"Dropper", L"Payload stored in Word document variables: " + std::to_wstring(d.chunks) + L" variables (" + d.prefix + L"*), " + std::to_wstring(pn.data.size() / 1024) + L" KB decoded",
                       std::wstring(L"The macro joins them") + (d.base64 ? L", Base64-decodes" : L"") + (d.xorKey ? L" and XORs with the variable \"" + d.keyName + L"\" (key: " + d.key + L")" : L"") +
                       L", then writes the file " + d.fileName + L". OleViewer rebuilt it without running anything: see " + pn.name, where);
            bool appdata = mac.find(L"%appdata%") != std::wstring::npos;
            AddIoc(a, L"file", (appdata ? L"%APPDATA%\\" : L"") + d.fileName, where);
            if (mac.find(L"scriptcontrol") != std::wstring::npos)
                AddFinding(a, SEV_HIGH, L"Execution", L"Runs the dropped file through MSScriptControl.ScriptControl (JScript statement, hidden)",
                           L"A script engine object runs a statement such as oShell.Run(\"<file>\", 0, false); no window is shown", ShortPath(doc, d.moduleNode));
            else if (mac.find(L".run") != std::wstring::npos || mac.find(L"shell(") != std::wstring::npos)
                AddFinding(a, SEV_HIGH, L"Execution", L"Starts the dropped file", L"The macro runs " + d.fileName + L" after writing it", ShortPath(doc, d.moduleNode));
            size_t cw = 0;
            for (size_t p = mac.find(L"createobject("); p != std::wstring::npos; p = mac.find(L"createobject(", p + 1)) {
                size_t q = p + 13; while (q < mac.size() && mac[q] == L' ') q++;
                if (q < mac.size() && mac[q] != L'"') cw++;
            }
            if (cw)
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"COM class names built at run time (" + std::to_wstring(cw) + L" CreateObject calls with computed names)",
                           L"Pieces such as \"MSXML\" & 2 & \".\" & \"DOMDocument\" hide the class from text searches", ShortPath(doc, d.moduleNode));
        }
        if (doc.VarDrops().empty() && total >= 50000)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Large data stored in Word document variables (" + std::to_wstring(doc.DocVars().size()) + L" variables, " + std::to_wstring(total / 1024) + L" KB)",
                       L"Macros can read this data with ThisDocument.Variables(...); the content is not shown in the macro source", L"Document variables");
        for (auto& c : D.chains)
            if (c.sink == L"MSScriptControl.ExecuteStatement")
                AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Base64-encoded script statement run through ScriptControl",
                           L"Decoded: " + c.layers.back().text.substr(0, 160), L"decoded command, " + doc.Get(c.module).name + L" line " + std::to_wstring(c.line));
    }
    // ---- exploits found in Equation Editor data, followed in the emulator
    for (auto& xp : doc.Exploits()) {
        const ExploitInfo& X = *xp;
        std::wstring where = ShortPath(doc, X.asmNode >= 0 ? X.asmNode : X.node);
        wchar_t b[256];
        swprintf(b, 256, L"Equation Editor exploit: a FONT record with a %u-byte name overflows its buffer (%s)", (unsigned)X.eq.nameLen, X.eq.cve.c_str());
        std::wstring d = L"The font name is x86 code";
        if (!X.eq.command.empty()) {
            swprintf(b, 256, L"Equation Editor exploit: a FONT record with a %u-byte name overflows its buffer (%s)", (unsigned)X.eq.nameLen, X.eq.cve.c_str());
            d = L"The font name is a command line";
        }
        if (X.eq.hasRet) { wchar_t r[96]; swprintf(r, 96, L"; it overwrites the return address with 0x%08X%s", X.eq.ret, InEqnedt(X.eq.ret) ? L" (inside EQNEDT32.EXE)" : L""); d += r; }
        if (!X.eq.command.empty()) d += L", run by WinExec: " + X.eq.command;
        if (!X.eq.font) {
            swprintf(b, 256, L"Shellcode hidden in an Equation Editor object that is not a valid Equation stream (%u bytes of code)", (unsigned)X.eq.nameLen);
            d = L"Executable x86 code starts at offset " + std::to_wstring(X.eq.name) + L" of the stream; the stream is named to look like an Ole10Native package. OleViewer followed it in an emulator - nothing was run";
        }
        AddFinding(a, SEV_HIGH, L"Exploit", b, d, where);
        if (X.eq.winexec)
            AddFinding(a, SEV_HIGH, L"Execution", L"Overflow returns into Equation Editor's own WinExec call (0x00430C12)",
                       L"No shellcode is needed: the font name is run as a command by EQNEDT32.EXE", where);
        if (X.run.jumps >= 8)
            AddFinding(a, SEV_MEDIUM, L"Obfuscation", L"Exploit code hidden behind " + std::to_wstring(X.run.jumps) + L" jumps (jump spaghetti)", L"", where);
        if (X.run.decrypted)
            AddFinding(a, SEV_HIGH, L"Obfuscation", L"Exploit code decrypts " + std::to_wstring(X.run.decrypted) + L" bytes of itself",
                       L"OleViewer's emulator ran the loop on a copy of the bytes; see Decrypted data.bin", where);
        bool dl = false, run = false, inj = false;
        std::wstring dls, runs, injs;
        for (auto& f : X.run.apis) {
            if (f.find(L"URLDownload") == 0 || f.find(L"Internet") == 0 || f.find(L"Http") == 0 || f.find(L"WinHttp") == 0) { dl = true; dls += (dls.empty() ? L"" : L", ") + f; }
            if (f.find(L"ShellExecute") == 0 || f.find(L"WinExec") == 0 || f.find(L"CreateProcess") == 0) { run = true; runs += (runs.empty() ? L"" : L", ") + f; }
            if (f.find(L"WriteProcessMemory") == 0 || f.find(L"CreateRemoteThread") == 0 || f.find(L"VirtualAlloc") == 0) { inj = true; injs += (injs.empty() ? L"" : L", ") + f; }
        }
        if (dl) AddFinding(a, SEV_HIGH, L"Download", L"Exploit code downloads a file", dls, where);
        if (run) AddFinding(a, SEV_HIGH, L"Execution", L"Exploit code starts a program", runs, where);
        if (inj) AddFinding(a, SEV_HIGH, L"Injection", L"Exploit code allocates or injects executable memory", injs, where);
        std::wstring all;
        for (auto& s : X.run.strings) all += s + L"\n";
        ScanText(a, all, where, true);
    }

    // ---- containers, objects, OOXML relationships, RTF objects
    struct RelId { std::wstring path, id; bool external; };
    std::vector<RelId> relIds;
    for (size_t i = 1; i < N.size(); i++) {
        const Node& n = N[i];
        std::wstring where = ShortPath(doc, (int)i);
        if (n.kind == NK_PAYLOAD) {
            std::wstring l = Lower(n.name);
            bool exe = false;
            for (const wchar_t* e : { L".exe", L".dll", L".scr", L".bat", L".cmd", L".ps1", L".vbs", L".js", L".hta", L".lnk", L".jar", L".wsf", L".msi", L".pif", L".com" })
                if (l.size() >= wcslen(e) && !l.compare(l.size() - wcslen(e), wcslen(e), e)) exe = true;
            AddFinding(a, exe ? SEV_HIGH : SEV_MEDIUM, L"Embedded object",
                       (exe ? L"Embedded executable/script file: " : L"Embedded file: ") + n.name, n.info, where);
            ScanText(a, BinaryStrings(n.data), where, true);
            AddIoc(a, L"file", n.name, where);
        } else if ((n.kind == NK_STREAM || n.kind == NK_PART) && !n.children.empty() &&
                   std::none_of(doc.Exploits().begin(), doc.Exploits().end(), [&](const std::shared_ptr<ExploitInfo>& x) { return x->node == (int)i; })) {
            AddFinding(a, SEV_LOW, L"Embedded object", L"Nested container: " + n.name, n.info, where);
        }
        if (n.hot)
            AddFinding(a, SEV_HIGH, L"Embedded object", L"RTF file stored inside an Office Open XML document: " + n.name,
                       L"Word opens it (for example as an altChunk) with its RTF parser; exploits and objects hidden there are missed by scanners that only read the OOXML parts. "
                       L"The RTF is analysed below it in the tree", where);
        if (n.kind == NK_STREAM && (n.name == L"EncryptedPackage" || n.name == L"EncryptionInfo"))
            AddFinding(a, SEV_INFO, L"Encryption", L"Document is encrypted (content cannot be inspected)", L"", where);
        if (n.kind == NK_PART && n.name.size() > 5 && !_wcsicmp(n.name.c_str() + n.name.size() - 5, L".rels")) {
            std::wstring x = DecodeText(n.data);
            bool prefixed = false;
            for (size_t p = x.find(L'<'); p != std::wstring::npos; p = x.find(L'<', p + 1)) {
                // <Relationship ...> with or without a namespace prefix (<ns0:Relationship), any whitespace after the name
                size_t q = p + 1, pre = q;
                while (q < x.size() && (iswalnum(x[q]) || x[q] == L'_' || x[q] == L'-')) q++;
                if (q < x.size() && x[q] == L':' && q > pre) { q++; }
                else q = pre;
                if (x.compare(q, 12, L"Relationship") != 0 || q + 12 >= x.size() || !iswspace(x[q + 12])) continue;
                if (q != pre) prefixed = true;
                size_t e = x.find(L'>', p);
                if (e == std::wstring::npos) break;
                std::wstring el = x.substr(p, e - p);
                relIds.push_back({ n.path, Attr(el, L"Id"), Attr(el, L"TargetMode") == L"External" });
                if (Attr(el, L"TargetMode") != L"External") continue;
                std::wstring target = Attr(el, L"Target"), type = Attr(el, L"Type");
                std::wstring kind = type.substr(type.find_last_of(L'/') + 1);
                bool remote = ContainsI(target, L"http") || ContainsI(target, L"\\\\") || ContainsI(target, L"file:") || ContainsI(target, L"mhtml");
                Severity s = SEV_LOW;
                if (remote && (kind == L"attachedTemplate" || kind == L"oleObject" || kind == L"frame" || kind == L"subDocument")) s = SEV_HIGH;
                else if (remote && kind != L"hyperlink") s = SEV_MEDIUM;
                AddFinding(a, s, L"External reference", L"External " + kind + L": " + target,
                           kind == L"attachedTemplate" ? L"Remote template injection loads content when opened" : L"Relationship with TargetMode=External", where);
                if (remote) AddIoc(a, L"url", target, where);
                a.extRefs.push_back({ kind, target, where, remote, (int)i });
                if (remote && kind == L"attachedTemplate") {
                    std::wstring seg = target.substr(0, target.find_first_of(L"?#"));
                    seg = seg.substr(seg.find_last_of(L'/') + 1);
                    if (seg.find(L'.') == std::wstring::npos)
                        AddFinding(a, SEV_MEDIUM, L"External reference", L"Remote template: the address has no file name or extension",
                                   L"Whatever the server answers is loaded as the template; what it serves cannot be seen in this file", where);
                }
            }
            if (prefixed)
                AddFinding(a, SEV_LOW, L"Obfuscation", L"Relationship file uses an XML namespace prefix that Word never writes",
                           L"The file was rewritten by a script or library; remote links can be added to an ordinary document this way", where);
        }
        bool exploitItem = false;
        for (auto& x : doc.Exploits()) if ((int)i == x->asmNode || (int)i == x->decryptedNode) exploitItem = true;
        if (exploitItem) {}                                                       // text comes from the emulator, below
        else if (n.kind == NK_XLM) ScanText(a, n.text, where, false);              // formulas and cell values (file names come from the decoded commands)
        else if (n.xlmBook >= 0) {                                               // workbook: its decoded strings, not raw bytes
            const XlmBook* B = doc.Book(n);
            if (B && n.kind == NK_STREAM && !B->decrypted == (n.name != L"Workbook (decrypted)")) {
                std::wstring all;
                for (auto& s : B->sst) all += s + L"\n";
                for (auto& sh : B->sheets)
                    for (auto& c : sh.cells) if (!c.second.formula && c.second.hasValue && !c.second.isNum) all += c.second.text + L"\n";
                ScanText(a, all, where, true);
                if (B->encrypted && !B->decrypted) ScanText(a, BinaryStrings(n.data), where, false);
            }
        }
        else if (n.hasData && n.kind != NK_VBA && n.kind != NK_PAYLOAD) ScanText(a, BinaryStrings(n.data), where, false);
    }

    // ---- Word settings: the attached template must match a relationship; lure leftovers next to a remote template
    {
        bool remoteTpl = false;
        for (auto& r : a.extRefs) if (r.remote && (r.kind == L"attachedTemplate" || r.kind == L"oleObject" || r.kind == L"frame" || r.kind == L"subDocument")) remoteTpl = true;
        for (size_t i = 1; i < N.size(); i++) {
            const Node& n = N[i];
            if (n.kind != NK_PART || !n.hasData) continue;
            if (n.name == L"settings.xml") {
                std::wstring x = DecodeText(n.data);
                size_t p = x.find(L"attachedTemplate");
                if (p == std::wstring::npos) continue;
                size_t s = x.rfind(L'<', p), e = x.find(L'>', p);
                if (s == std::wstring::npos || e == std::wstring::npos) continue;
                std::wstring id = Attr(x.substr(s, e - s), L"r:id");
                size_t sl = n.path.find_last_of(L'/');
                std::wstring relsPath = (sl == std::wstring::npos ? L"" : n.path.substr(0, sl + 1)) + L"_rels/" + n.name + L".rels";
                bool found = false, ext = false;
                for (auto& r : relIds) if (r.path == relsPath && r.id == id) { found = true; ext = r.external; }
                if (!found)
                    AddFinding(a, SEV_LOW, L"Obfuscation", L"settings.xml names an attached template (" + id + L") that has no matching relationship",
                               L"Word ignores it; the file may have been edited by hand", ShortPath(doc, (int)i));
                else if (!ext)
                    AddFinding(a, SEV_INFO, L"External reference", L"Attached template is stored inside the file", L"Relationship " + id + L" is not external", ShortPath(doc, (int)i));
            }
            if (remoteTpl && (n.name == L"document.xml" || n.name.compare(0, 6, L"header") == 0 || n.name.compare(0, 6, L"footer") == 0)) {
                std::wstring x = Lower(DecodeText(n.data));
                for (const wchar_t* k : { L"error! no text of specified style", L"error! reference source not found", L"error! bookmark not defined", L"error! no table of contents" })
                    if (x.find(k) != std::wstring::npos) {
                        AddFinding(a, SEV_LOW, L"Document", L"Leftover Word field error text (\"Error! ...\") next to a remote template",
                                   L"Weak sign of a lure assembled from a template; on its own it means little", ShortPath(doc, (int)i));
                        break;
                    }
            }
        }
    }
    // ---- servers given by IP address
    {
        std::set<std::wstring> hosts;
        for (auto& io : std::vector<Ioc>(a.iocs)) {
            if (io.type != L"url") continue;
            size_t p = io.value.find(L"//");
            if (p == std::wstring::npos) continue;
            std::wstring h = io.value.substr(p + 2);
            h = h.substr(0, h.find_first_of(L"/:?#"));
            int dots = 0; bool digits = !h.empty();
            for (wchar_t c : h) { if (c == L'.') dots++; else if (!iswdigit(c)) digits = false; }
            if (digits && dots == 3 && hosts.insert(h).second)
                AddFinding(a, SEV_MEDIUM, L"Network", L"Contacts a server by IP address instead of a name: " + h,
                           (h.compare(0, 8, L"192.168.") == 0 || h.compare(0, 3, L"10.") == 0 || h.compare(0, 4, L"127.") == 0 || (h.compare(0, 4, L"172.") == 0 && _wtoi(h.c_str() + 4) >= 16 && _wtoi(h.c_str() + 4) <= 31)
                                ? L"Private (internal) address: cannot be reached from the Internet - a test or staging server, or a sample prepared for a lab. " : L"Legitimate documents rarely do this; ") + io.value, io.location);
        }
    }

    // ---- remote content pulled in when the document opens: diagnostics frame, injected HTML, summary, decoy
    {
        int frames = 0;
        for (auto& r : a.extRefs)
            if (r.kind == L"frame") {
                std::wstring l = Lower(r.target);
                if (l.find(L"windows/diagnostics") != std::wstring::npos || l.find(L"windows\\diagnostics") != std::wstring::npos || l.find(L"msdt") != std::wstring::npos) {
                    AddFinding(a, SEV_HIGH, L"Exploit", L"Frame that points into the Windows diagnostics folder: " + r.target,
                               L"Legitimate documents never reference the Windows diagnostic tool. This matches the pattern of Microsoft Support Diagnostic Tool abuse (Follina family); what it would run cannot be told from this file alone", r.where);
                    a.remoteSources++;
                }
                frames++;
            }
        for (size_t i = 0; i < N.size(); i++)
            if (N[i].kind == NK_PART && N[i].hasData && N[i].name == L"document.xml") {
                std::wstring x = Widen(std::string(N[i].data.begin(), N[i].data.end()), CP_UTF8);
                for (const wchar_t* k : { L"link rel=stylesheet", L"link rel=\"stylesheet\"", L"<link rel=" }) {
                    size_t p = Lower(x).find(k);
                    if (p == std::wstring::npos) continue;
                    size_t e = x.find(L'<', p);
                    AddFinding(a, SEV_MEDIUM, L"Exploit", L"Visible document text contains an HTML link tag: " + x.substr(p, (e == std::wstring::npos ? x.size() : e) - p).substr(0, 160),
                               L"Text like this is written into a document to be parsed as HTML by a second component (for example the frame or diagnostic handler), not to be read by the user", ShortPath(doc, (int)i));
                    break;
                }
            }
        if (a.remoteSources >= 2)
            AddFinding(a, SEV_HIGH, L"Download", L"Layered remote loading: " + std::to_wstring(a.remoteSources) + L" parts fetch content from a server, share or local handler when the document opens",
                       L"Several independent triggers (link objects, WebDAV, frames) are combined so that blocking one still leaves the others", a.fileName);
        size_t objBytes = 0;
        for (auto& rd : doc.Rtfs()) for (auto& o : rd.info->objects) if (o.node >= 0) objBytes += doc.Get(o.node).data.size();
        if (a.remoteSources >= 1 && objBytes > 0 && doc.Rtfs().size() && objBytes * 20 < (size_t)a.fileSize)
            AddFinding(a, SEV_LOW, L"Obfuscation", L"The active parts hide in a large ordinary document: objects use " + std::to_wstring(objBytes / 1024) + L" KB of " + std::to_wstring(a.fileSize / 1024) + L" KB",
                       L"The rest is decoy content (text and pictures) that makes the file look harmless", a.fileName);
    }

    // ---- tree highlight: items that hold a URL or suspicious code (Medium or High findings, URL indicators)
    {
        std::map<std::wstring, std::vector<int>> byPath;
        std::map<std::wstring, int> byName;
        for (size_t i = 0; i < N.size(); i++) {
            byPath[ShortPath(doc, (int)i)].push_back((int)i);
            if (N[i].kind == NK_VBA || N[i].kind == NK_XLM || N[i].kind == NK_PAYLOAD || N[i].kind == NK_ASM) byName.emplace(N[i].name, (int)i);
        }
        auto mark = [&](const std::wstring& loc) {
            for (size_t s = 0; s < loc.size();) {
                size_t e = loc.find(L"; ", s);
                std::wstring part = loc.substr(s, e == std::wstring::npos ? std::wstring::npos : e - s);
                s = e == std::wstring::npos ? loc.size() : e + 2;
                for (const wchar_t* pre : { L"decoded command, ", L"decoded string, " })
                    if (part.compare(0, wcslen(pre), pre) == 0) part = part.substr(wcslen(pre));
                auto it = byPath.find(part);
                if (it != byPath.end()) { for (int id : it->second) a.suspicious.insert(id); continue; }
                size_t ln = part.rfind(L" line ");
                if (ln != std::wstring::npos) { auto nm = byName.find(part.substr(0, ln)); if (nm != byName.end()) a.suspicious.insert(nm->second); }
            }
        };
        for (auto& f : a.findings) if (f.sev >= SEV_MEDIUM) mark(f.location);
        for (auto& io : a.iocs) if (io.type == L"url") mark(io.location);
    }
    // ---- score + verdict
    int score = 0;
    bool autoRun = false, exec = false;
    for (auto& f : a.findings) {
        score += f.sev == SEV_HIGH ? 30 : f.sev == SEV_MEDIUM ? 10 : f.sev == SEV_LOW ? 3 : 0;
        if (f.category == L"Auto-execution") autoRun = true;
        if (f.sev == SEV_HIGH && (f.category == L"Execution" || f.category == L"Exploit" || f.category == L"Download" || f.category == L"Injection")) exec = true;
    }
    if (autoRun && exec) score += 25;
    a.score = score > 100 ? 100 : score;
    a.verdict = a.score == 0 ? L"No indicators" : a.score < 15 ? L"Low risk" : a.score < 60 ? L"Suspicious" : L"Likely malicious";
    std::stable_sort(a.findings.begin(), a.findings.end(), [](const Finding& x, const Finding& y) { return x.sev > y.sev; });

    // ---- OLE flow graph: document -> containers -> objects / macros (interesting nodes only)
    Graph& g = a.oleFlow;
    g.title = L"OLE flow";
    std::vector<int> gid(N.size(), -1);
    for (size_t i = 0; i < N.size(); i++) {
        const Node& n = N[i];
        GStyle st; std::wstring sub;
        bool objStorage = false;
        if (n.kind == NK_STORAGE)
            for (int c : n.children) { const std::wstring& cn = N[c].name; if (cn == L"[1]Ole10Native" || cn == L"[1]CompObj" || cn == L"[1]Ole") objStorage = true; }
        if (n.kind == NK_ROOT) { st = GS_DOC; sub = a.format; }
        else if (n.kind == NK_PAYLOAD) { st = GS_PAYLOAD; sub = L"embedded file, " + std::to_wstring(n.data.size()) + L" bytes"; }
        else if (n.kind == NK_OBJECT) { st = GS_OBJECT; sub = L"RTF object"; }
        else if (n.kind == NK_VBA) { st = GS_MODULE; sub = L"VBA module"; }
        else if (n.kind == NK_STORAGE && n.name == L"VBA") { st = GS_VBAPROJECT; sub = L"VBA project"; }
        else if ((n.kind == NK_STREAM || n.kind == NK_PART) && !n.children.empty()) {
            st = GS_CONTAINER;
            sub = Cfb::IsCfb(n.data.data(), n.data.size()) ? L"embedded OLE"
                : n.data.size() >= 4 && n.data[0] == 'P' && n.data[1] == 'K' ? L"embedded ZIP"
                : n.name.find(L"Ole10Native") != std::wstring::npos ? L"OLE package" : L"container";
        } else if (objStorage) { st = GS_OBJECT; sub = L"OLE object storage"; }
        else if (n.hot) { st = GS_EXTERNAL; sub = L"RTF file inside the document"; }
        else continue;
        gid[i] = g.AddNode(n.name, sub, st, (int)i);
        int p = n.parent;
        while (p >= 0 && gid[p] < 0) p = N[p].parent;
        if (p >= 0) g.AddEdge(gid[p], gid[i]);
    }
    for (size_t i = 0; i < N.size(); i++) {                 // click target: the item, at the first URL found in it
        if (gid[i] < 0) continue;
        std::wstring sp = ShortPath(doc, (int)i);
        for (auto& io : a.iocs) if (io.type == L"url" && io.location == sp) { g.SetTarget(gid[i], (int)i, io.value); break; }
    }
    for (auto& r : a.extRefs)
        if (r.remote && r.kind != L"hyperlink" && g.nodes.size() < 400) {
            int e = g.AddNode(L"External " + r.kind, r.target, GS_EXTERNAL, r.node);
            g.SetTarget(e, r.node, r.target);
            g.AddEdge(0, e, true);
        }
    {                                                       // addresses found inside objects: object -> server
        std::map<std::wstring, int> pathNode;
        for (size_t i = 0; i < N.size(); i++) pathNode.emplace(ShortPath(doc, (int)i), (int)i);
        std::set<std::wstring> seen;
        for (auto& r : a.extRefs) seen.insert(r.target);
        for (auto& io : a.iocs) {
            if (io.type != L"url" || seen.count(io.value) || g.nodes.size() > 300) continue;
            auto pn = pathNode.find(io.location);
            if (pn == pathNode.end()) continue;
            int up = pn->second;
            while (up >= 0 && gid[up] < 0) up = N[up].parent;
            if (up < 0) continue;
            seen.insert(io.value);
            std::wstring host = io.value;
            size_t s = host.find(L"//");
            host = host.compare(0, 2, L"\\\\") == 0 ? host.substr(2) : (s == std::wstring::npos ? host : host.substr(s + 2));
            host = host.substr(0, host.find_first_of(L"/\\?#"));
            bool unc = io.value.compare(0, 2, L"\\\\") == 0;
            int e = g.AddNode(host, unc ? L"WebDAV / network share" : L"address in the object: " + io.value.substr(0, 60), GS_EXTERNAL, pn->second);
            g.SetTarget(e, pn->second, io.value);
            g.AddEdge(gid[up], e, true);
        }
    }
    g.Layout();

    // ---- macro flow graph: trigger -> auto-exec procs -> callees -> suspicious APIs -> decoded behaviour
    Graph& m = a.macroFlow;
    m.title = L"Macro flow";
    std::map<size_t, int> chainFrom;                        // decoded chain -> diagram node it starts from
    int trigNode = -1;
    if (!a.procs.empty()) {
        std::vector<char> builder(a.procs.size(), 0), grouped(a.procs.size(), 0);
        std::vector<int> nBuild(a.procs.size(), 0);
        for (size_t i = 0; i < a.procs.size(); i++) builder[i] = D.builders.count(Lower(a.procs[i].name)) ? 1 : 0;
        for (size_t i = 0; i < a.procs.size(); i++) {            // several string builders -> one grouped box
            for (int c : a.procs[i].calls) if (builder[c]) nBuild[i]++;
            if (nBuild[i] >= 2) for (int c : a.procs[i].calls) if (builder[c]) grouped[c] = 1;
        }
        std::vector<char> keep(a.procs.size(), a.procs.size() <= 60);
        if (a.procs.size() > 60) {                 // large projects: only reachable-from-entry or suspicious procedures
            std::vector<int> st;
            for (size_t i = 0; i < a.procs.size(); i++) if (a.procs[i].autoExec || !a.procs[i].apis.empty()) { keep[i] = 1; st.push_back((int)i); }
            while (!st.empty()) { int u = st.back(); st.pop_back(); for (int v : a.procs[u].calls) if (!keep[v]) { keep[v] = 1; st.push_back(v); } }
        }
        for (size_t i = 0; i < a.procs.size(); i++) if (grouped[i]) keep[i] = 0;
        int trig = -1;
        for (auto& p : a.procs) if (p.autoExec) { trig = m.AddNode(L"Document opened", L"automatic trigger", GS_TRIGGER, -1); break; }
        trigNode = trig;
        std::vector<int> pid(a.procs.size(), -1), gnode(a.procs.size(), -1);
        for (size_t i = 0; i < a.procs.size(); i++) {
            if (!keep[i]) continue;
            const VbaProc& p = a.procs[i];
            pid[i] = m.AddNode(p.name, doc.Get(p.module).name + L" : line " + std::to_wstring(p.line), p.autoExec ? GS_PROC_AUTO : GS_PROC, (int)i);
            if (p.autoExec && trig >= 0) m.AddEdge(trig, pid[i]);
        }
        std::vector<std::pair<std::wstring, int>> apiNodes;
        for (size_t i = 0; i < a.procs.size(); i++) {
            if (pid[i] < 0) continue;
            if (nBuild[i] >= 2) {
                gnode[i] = m.AddNode(std::to_wstring(nBuild[i]) + L" string-building functions", L"each returns a piece of hidden text", GS_PROC, -1);
                m.AddEdge(pid[i], gnode[i]);
            }
            for (int c : a.procs[i].calls) if (pid[c] >= 0) m.AddEdge(pid[i], pid[c]);
            for (auto& api : a.procs[i].apis) {
                const Kw* kw = nullptr;
                for (auto& k : kKw) {
                    std::wstring lab = k.m == M_STRING ? L"\"" + std::wstring(k.word) + L"\"" : std::wstring(k.word);
                    if (lab == api) { kw = &k; break; }
                }
                if (!kw || kw->sev < SEV_MEDIUM) continue;    // keep the diagram readable: skip Chr & co.
                int id = -1;
                for (auto& an : apiNodes) if (an.first == api) id = an.second;
                if (id < 0) { id = m.AddNode(api, kw->cat, kw->sev == SEV_HIGH ? GS_API_HIGH : GS_API_MED, -1); apiNodes.push_back({ api, id }); m.SetTarget(id, a.procs[i].module, api, a.procs[i].line); }
                m.AddEdge(pid[i], id);
            }
        }
        for (size_t ci = 0; ci < D.chains.size(); ci++) {
            const DecodedChain& c = D.chains[ci];
            for (size_t i = 0; i < a.procs.size(); i++)
                if (a.procs[i].module == c.module && a.procs[i].name == c.proc && pid[i] >= 0) chainFrom[ci] = gnode[i] >= 0 ? gnode[i] : pid[i];
        }
    }
    // what the decoded commands do: sink -> programs started -> download URLs -> what happens to the download
    auto programs = [](const std::wstring& text) {                  // programs named in a command line, in order
        static const struct { const wchar_t* w; const wchar_t* name; } kProg[] = {
            { L"cmd", L"cmd.exe" }, { L"powershell", L"PowerShell" }, { L"pwsh", L"PowerShell" }, { L"mshta", L"mshta.exe" },
            { L"wscript", L"wscript.exe" }, { L"cscript", L"cscript.exe" }, { L"rundll32", L"rundll32.exe" }, { L"regsvr32", L"regsvr32.exe" },
            { L"certutil", L"certutil.exe" }, { L"bitsadmin", L"bitsadmin.exe" }, { L"msiexec", L"msiexec.exe" }, { L"curl", L"curl.exe" },
            { L"schtasks", L"schtasks.exe" } };
        std::vector<std::pair<size_t, std::wstring>> found;
        std::wstring l = Lower(text);
        for (auto& p : kProg) {
            size_t len = wcslen(p.w);
            for (size_t q = l.find(p.w); q != std::wstring::npos; q = l.find(p.w, q + 1)) {
                bool before = q == 0 || !iswalnum(l[q - 1]);
                wchar_t nx = q + len < l.size() ? l[q + len] : L' ';
                bool after = nx == L' ' || nx == L'.' || nx == L'"' || nx == L'\'' || nx == L'\t' || nx == L'^';
                if (before && after) { found.push_back({ q, p.name }); break; }
            }
        }
        std::sort(found.begin(), found.end());
        std::vector<std::wstring> r;
        for (auto& f : found) if (r.empty() || r.back() != f.second) r.push_back(f.second);
        return r;
    };
    // a click on a decoded-command node opens "Decoded commands" at that command, then at the text
    auto decTarget = [&](int node, size_t ci, const std::wstring& what) {
        m.SetTarget(node, GT_DECODED, L"== Command " + std::to_wstring(ci + 1) + L":" + (what.empty() ? L"" : L"\n" + what));
    };
    // RTF exploits: Document opened -> object -> Equation Editor -> overflow -> exploit code -> what it fetches
    for (auto& xp : doc.Exploits()) {
        const ExploitInfo& X = *xp;
        const RtfObject* ro = nullptr;
        for (int p = X.node; p >= 0 && !ro; p = doc.Get(p).parent)
            for (auto& rd : doc.Rtfs()) for (auto& o : rd.info->objects) if (o.node == p) ro = &o;
        if (trigNode < 0) trigNode = m.AddNode(L"Document opened", L"automatic trigger", GS_TRIGGER, -1);
        int last = trigNode;
        int codeNode = X.asmNode >= 0 ? X.asmNode : X.node;
        if (ro && ro->objupdate) { int n = m.AddNode(L"\\objupdate", L"object loads without a click", GS_PROC_AUTO, -1); m.AddEdge(last, n); last = n; if (ro->node >= 0) m.SetTarget(n, ro->node, L"\\objupdate"); }
        std::wstring cls = ro ? Widen(Ole1KnownClass(ro->ole.cls).empty() ? ro->ole.cls : Ole1KnownClass(ro->ole.cls), CP_ACP) : L"Equation";
        int n = m.AddNode(cls + L" object", L"starts EQNEDT32.EXE", GS_API_HIGH, -1); m.AddEdge(last, n); last = n;
        if (ro && ro->node >= 0) m.SetTarget(n, ro->node);
        n = m.AddNode(L"Font name overflow", X.eq.cve, GS_API_HIGH, -1); m.AddEdge(last, n); last = n;
        m.SetTarget(n, X.node, L"", 0);
        if (!X.eq.command.empty()) {
            for (size_t ci = 0; ci < D.chains.size(); ci++) if (D.chains[ci].module == X.asmNode) chainFrom[ci] = last;
            continue;
        }
        n = m.AddNode(L"Exploit code", X.run.jumps >= 8 ? L"hidden behind " + std::to_wstring(X.run.jumps) + L" jumps" : L"x86 code", GS_API_HIGH, -1); m.AddEdge(last, n); last = n;
        m.SetTarget(n, codeNode);
        if (X.run.decrypted) { n = m.AddNode(L"Decrypts next layer", std::to_wstring(X.run.decrypted) + L" bytes", GS_API_HIGH, -1); m.AddEdge(last, n); last = n; m.SetTarget(n, X.decryptedNode >= 0 ? X.decryptedNode : codeNode); }
        Analysis tmp;
        std::wstring all;
        for (auto& s : X.run.strings) all += s + L"\n";
        ScanText(tmp, all, L"", true);
        std::vector<int> urls;
        for (auto& io : tmp.iocs) {
            if (io.type != L"url" || urls.size() >= 6) continue;
            std::wstring host = io.value.substr(io.value.find(L"//") + 2);
            host = host.substr(0, host.find(L'/'));
            int u = m.AddNode(host, L"download URL", GS_EXTERNAL, -1);
            m.AddEdge(last, u);
            m.SetTarget(u, codeNode, io.value);
            urls.push_back(u);
        }
        bool runs = false;
        for (auto& f : X.run.apis) if (f.find(L"ShellExecute") == 0 || f.find(L"WinExec") == 0 || f.find(L"CreateProcess") == 0) runs = true;
        for (auto& io : tmp.iocs) {
            if (io.type != L"file" || urls.empty()) continue;
            std::wstring f = io.value.substr(io.value.find_last_of(L"\\/") + 1);
            int x = m.AddNode(f, (io.value.find(L'%') != std::wstring::npos ? L"saved to " + io.value.substr(0, io.value.find_last_of(L"\\/")) : std::wstring(L"saved to disk")) + (runs ? L", then started" : L""), GS_API_HIGH, -1);
            for (int u : urls) m.AddEdge(u, x);
            m.SetTarget(x, codeNode, f);
            break;
        }
    }
    // remote relationships: Document opened -> remote reference -> host -> what the server decides
    for (auto& r : a.extRefs) {
        if (!r.remote || !(r.kind == L"attachedTemplate" || r.kind == L"oleObject" || r.kind == L"frame" || r.kind == L"subDocument")) continue;
        if (trigNode < 0) trigNode = m.AddNode(L"Document opened", L"automatic trigger", GS_TRIGGER, -1);
        if (Lower(r.target).compare(0, 8, L"file:///") == 0) {         // a frame to a file on this computer, not a server
            int ln = m.AddNode(L"Local " + r.kind, L"opened when the document opens", GS_API_HIGH, -1);
            m.AddEdge(trigNode, ln); m.SetTarget(ln, r.node, r.target);
            std::wstring fn = r.target.substr(r.target.find_last_of(L'/') + 1);
            bool diag = ContainsI(r.target, L"diagnostics");
            int fnode = m.AddNode(fn, diag ? L"Windows diagnostic tool input" : L"local file", GS_EXTERNAL, -1);
            m.AddEdge(ln, fnode); m.SetTarget(fnode, r.node, r.target);
            continue;
        }
        bool tpl = r.kind == L"attachedTemplate";
        int n = m.AddNode(tpl ? L"Remote template" : L"Remote " + r.kind, tpl ? L"fetched when the document opens" : L"loaded from the server", GS_API_HIGH, -1);
        m.AddEdge(trigNode, n);
        m.SetTarget(n, r.node, r.target);
        size_t s = r.target.find(L"//");
        std::wstring host = s == std::wstring::npos ? r.target : r.target.substr(s + 2);
        host = host.substr(0, host.find_first_of(L"/?#"));
        int u = m.AddNode(host, L"server", GS_EXTERNAL, -1);
        m.AddEdge(n, u);
        m.SetTarget(u, r.node, r.target);
        if (tpl) { int x = m.AddNode(L"Server's answer", L"can be a macro template (.dotm) or an exploit", GS_API_HIGH, -1); m.AddEdge(u, x); m.SetTarget(x, r.node, r.target); }
    }
    if (a.procs.empty() && a.xlmSheets.empty() && (!doc.Exploits().empty() || !a.extRefs.empty())) m.title = L"Attack flow";
    // Excel 4.0 macro sheets: Workbook opened -> Auto_Open (sheet!cell) -> commands found by the emulator
    std::map<int, int> xlmFrom;                             // macro sheet node -> diagram node
    for (size_t bi = 0; bi < doc.BookCount(); bi++) {
        const XlmBook& B = *doc.BookAt(bi);
        for (auto& nm : B.names) {
            if (!nm.f || !XlmIsAutoName(nm.name) || nm.f->k != XNode::REF || nm.f->sheet < 0) continue;
            int sheetNode = -1;
            for (size_t i = 0; i < doc.Nodes().size(); i++)
                if (doc.Nodes()[i].kind == NK_XLM && doc.Nodes()[i].xlmBook == (int)bi && doc.Nodes()[i].xlmSheet == nm.f->sheet) sheetNode = (int)i;
            if (trigNode < 0) trigNode = m.AddNode(L"Workbook opened", L"automatic trigger", GS_TRIGGER, -1);
            int n = m.AddNode(nm.name, L"Excel 4.0 macro at " + XlmRef(B, nm.f->sheet, nm.f->row, nm.f->col, -1), GS_PROC_AUTO, -1);
            m.AddEdge(trigNode, n);
            if (sheetNode >= 0) m.SetTarget(n, sheetNode);
            if (sheetNode >= 0 && !xlmFrom.count(sheetNode)) xlmFrom[sheetNode] = n;
        }
    }
    for (size_t ci = 0; ci < D.chains.size(); ci++) {
        const DecodedChain& c = D.chains[ci];
        if (chainFrom.count(ci) || c.module < 0 || doc.Get(c.module).kind != NK_XLM) continue;
        auto f = xlmFrom.find(c.module);
        if (f == xlmFrom.end()) xlmFrom[c.module] = m.AddNode(doc.Get(c.module).name, L"Excel 4.0 macro sheet", GS_PROC, -1);
        m.SetTarget(xlmFrom[c.module], c.module);
        chainFrom[ci] = xlmFrom[c.module];
    }
    std::map<size_t, int> endNode;                          // chain -> last diagram node it reaches
    std::map<int, int> dropNode;                            // dropped file node -> diagram node
    auto linkScript = [&](size_t ci) {
        const DecodedChain& c = D.chains[ci];
        if (chainFrom.count(ci) || c.module < 0 || doc.Get(c.module).kind != NK_PAYLOAD) return;
        const Node& pn = doc.Get(c.module);
        bool inRtf = false;
        for (int p = pn.parent; p >= 0; p = doc.Get(p).parent) for (auto& rd : doc.Rtfs()) for (auto& o : rd.info->objects) if (o.node == p) inRtf = true;
        if (!dropNode.count(c.module)) {
            int from = -1;
            if (inRtf) { if (trigNode < 0) trigNode = m.AddNode(L"Document opened", L"automatic trigger", GS_TRIGGER, -1); from = trigNode; }
            int d = m.AddNode(pn.name, inRtf ? L"Package: Word saves it to %TEMP% when the document opens" : L"dropped script", GS_API_MED, -1);
            if (from >= 0) m.AddEdge(from, d);
            m.SetTarget(d, c.module);
            dropNode[c.module] = d;
        }
        int src = dropNode[c.module];
        for (auto& e : endNode) {                           // started by an exploit command that names this file
            std::wstring cmd = Lower(D.chains[e.first].layers[0].text);
            if (cmd.find(Lower(pn.name)) != std::wstring::npos) { m.AddEdge(src, e.second); src = e.second; break; }
        }
        chainFrom[ci] = src;
    };
    for (size_t ci = 0; ci < D.chains.size(); ci++) {
        linkScript(ci);
        if (!chainFrom.count(ci)) continue;
        const DecodedChain& c = D.chains[ci];
        bool obf = false, enc = false;
        for (auto& ly : c.layers) {
            if (ly.title.find(L"^ escape") != std::wstring::npos || ly.title.find(L"FOR loop") != std::wstring::npos) obf = true;
            if (ly.title.find(L"EncodedCommand") != std::wstring::npos) enc = true;
        }
        int last = m.AddNode(c.sink, c.sink.compare(0, 4, L"CALL") ? L"runs the hidden command" : L"Windows function call", GS_API_HIGH, -1);
        m.AddEdge(chainFrom[ci], last);
        decTarget(last, ci, L"");
        std::vector<std::wstring> seen;
        for (auto& ly : c.layers)
            for (auto& prog : programs(ly.text)) {
                if (std::find(seen.begin(), seen.end(), prog) != seen.end()) continue;
                seen.push_back(prog);
                std::wstring sub = prog == L"cmd.exe" ? (obf ? L"obfuscated command line" : L"command line")
                                 : prog == L"PowerShell" ? (enc ? L"Base64-encoded script" : L"script")
                                 : prog == L"mshta.exe" ? L"runs an HTML application (HTA)" : L"started";
                int n = m.AddNode(prog, sub, GS_API_HIGH, -1);
                m.AddEdge(last, n);
                last = n;
                { std::wstring kw = Lower(prog); if (kw.size() > 4 && kw.compare(kw.size() - 4, 4, L".exe") == 0) kw.resize(kw.size() - 4); decTarget(n, ci, kw); }
            }
        endNode[ci] = last;
        Analysis tmp;
        ScanText(tmp, c.layers.back().text, L"", true);
        std::vector<int> urls;
        for (auto& io : tmp.iocs) {
            if (io.type != L"url" || urls.size() >= 8) continue;
            std::wstring host = io.value.substr(io.value.find(L"//") + 2);
            host = host.substr(0, host.find(L'/'));
            int u = m.AddNode(host, L"download URL", GS_EXTERNAL, -1);
            m.AddEdge(last, u);
            decTarget(u, ci, io.value);
            urls.push_back(u);
        }
        std::wstring fin = Lower(c.layers.back().text);
        if (fin.find(L".zip") != std::wstring::npos && !urls.empty()) {
            bool run = fin.find(L"start-process") != std::wstring::npos;
            int x = m.AddNode(L"Downloaded .zip", run ? L"extracted, then a program from it is started" : L"saved to disk", GS_API_HIGH, -1);
            for (int u : urls) m.AddEdge(u, x);
            decTarget(x, ci, L".zip");
        } else if (fin.find(L".exe") != std::wstring::npos && !urls.empty()) {
            bool run = fin.find(L"invoke-item") != std::wstring::npos || fin.find(L"start-process") != std::wstring::npos || fin.find(L".run") != std::wstring::npos;
            int x = m.AddNode(L"Downloaded .exe", run ? L"saved, then started" : L"saved to disk", GS_API_HIGH, -1);
            for (int u : urls) m.AddEdge(u, x);
            decTarget(x, ci, L".exe");
        } else if (!seen.empty() && seen.back() == L"mshta.exe" && !urls.empty()) {
            int x = m.AddNode(L"Remote HTA script", L"downloaded and run by mshta", GS_API_HIGH, -1);
            for (int u : urls) m.AddEdge(u, x);
            decTarget(x, ci, L"mshta");
        }
    }
    // macro droppers: Document_Open -> document variables -> decode -> file -> script engine
    for (auto& d : doc.VarDrops()) {
        int from = -1;
        for (auto& p : a.procs) if (p.autoExec && p.module == d.moduleNode)
            for (size_t k = 0; k < m.nodes.size() && from < 0; k++) if (m.nodes[k].title == p.name && m.nodes[k].style == GS_PROC_AUTO) from = (int)k;
        if (from < 0) { if (trigNode < 0) trigNode = m.AddNode(L"Document opened", L"automatic trigger", GS_TRIGGER, -1); from = trigNode; }
        int v = m.AddNode(L"Document variables", std::to_wstring(d.chunks) + L" chunks, " + std::to_wstring(d.chars / 1024) + L" KB of text", GS_API_MED, -1);
        m.AddEdge(from, v); m.SetTarget(v, d.varsNode);
        int dec = m.AddNode(d.xorKey ? L"Base64 + XOR decode" : d.base64 ? L"Base64 decode" : L"Join chunks", d.xorKey ? L"key in variable " + d.keyName : L"in the macro", GS_API_HIGH, -1);
        m.AddEdge(v, dec); m.SetTarget(dec, d.moduleNode, L"Variables(");
        std::wstring mac = Lower(doc.Get(d.moduleNode).text);
        int f = m.AddNode(d.fileName, mac.find(L"%appdata%") != std::wstring::npos ? L"written to %APPDATA%" : L"written to disk", GS_API_HIGH, -1);
        m.AddEdge(dec, f); m.SetTarget(f, d.payloadNode);
        if (mac.find(L"scriptcontrol") != std::wstring::npos) {
            int r = m.AddNode(L"ScriptControl (JScript)", L"runs the file hidden", GS_API_HIGH, -1);
            m.AddEdge(f, r); m.SetTarget(r, d.moduleNode, L"ExecuteStatement");
        }
    }
    m.Layout();
}
