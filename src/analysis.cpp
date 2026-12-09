// analysis.cpp - triage of a loaded Document (no regex: hand-written scanners keep the exe small)
#include <windows.h>
#include <bcrypt.h>
#include "analysis.h"
#include "render.h"
#include <algorithm>
#include <cwctype>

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
    for (auto& i : a.iocs) if (i.type == type && !_wcsicmp(i.value.c_str(), v.c_str())) return;
    if (a.iocs.size() < 500) a.iocs.push_back({ type, v, loc });
}

// ------------------------------------------------------------------ IOC scanning
bool BenignUrl(const std::wstring& u) {
    static const wchar_t* ok[] = { L"schemas.openxmlformats.org", L"schemas.microsoft.com", L"www.w3.org", L"purl.org",
        L"ns.adobe.com", L"schemas.xmlsoap.org", L"www.microsoft.com/office", L"office.microsoft.com", L"go.microsoft.com", nullptr };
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
        if (ip.compare(0, 2, L"0.") && ip != L"127.0.0.1" && ip != L"255.255.255.255") AddIoc(a, L"ip", ip, where);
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
                if (p - s >= 1) AddIoc(a, L"file", t.substr(s, e - s), where);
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

std::wstring Attr(const std::wstring& elem, const wchar_t* name) {
    std::wstring key = std::wstring(L" ") + name + L"=\"";
    size_t p = elem.find(key);
    if (p == std::wstring::npos) return L"";
    p += key.size();
    size_t e = elem.find(L'"', p);
    return e == std::wstring::npos ? L"" : elem.substr(p, e - p);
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
            const std::wstring& tok = isStr ? b.strs[t - b.ids.size()] : b.ids[t];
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

    for (auto& p : a.procs)
        if (p.autoExec)
            AddFinding(a, SEV_HIGH, L"Auto-execution", L"Macro runs automatically: " + p.name,
                       L"Entry point executed when the document is opened/closed", doc.Get(p.module).name + L" line " + std::to_wstring(p.line));
    if (!a.modules.empty())
        AddFinding(a, SEV_LOW, L"Macros", L"Document contains VBA macros (" + std::to_wstring(a.modules.size()) + L" module(s))",
                   L"Source code decompressed from the VBA project", ShortPath(doc, doc.Get(a.modules[0]).parent));

    // ---- containers, objects, OOXML relationships, RTF objects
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
        } else if (n.kind == NK_OBJECT) {
            std::wstring cls;
            if (n.data.size() > 12) {
                uint32_t cl = n.data[8] | (n.data[9] << 8) | (n.data[10] << 16) | ((uint32_t)n.data[11] << 24);
                if (cl > 0 && cl < 128 && 12 + cl <= n.data.size()) cls = Widen(std::string((const char*)&n.data[12], cl - 1), CP_ACP);
            }
            Severity s = SEV_MEDIUM;
            std::wstring t = L"RTF embedded object" + (cls.empty() ? L"" : L" (class " + cls + L")");
            if (ContainsI(cls, L"equation")) { s = SEV_HIGH; t += L" - Equation Editor, CVE-2017-11882 / CVE-2018-0802"; }
            if (ContainsI(cls, L"ole2link")) { s = SEV_HIGH; t += L" - OLE2Link, CVE-2017-0199"; }
            AddFinding(a, s, L"Embedded object", t, n.info, where);
        } else if ((n.kind == NK_STREAM || n.kind == NK_PART) && !n.children.empty()) {
            AddFinding(a, SEV_LOW, L"Embedded object", L"Nested container: " + n.name, n.info, where);
        }
        if (n.kind == NK_STREAM && (n.name == L"EncryptedPackage" || n.name == L"EncryptionInfo"))
            AddFinding(a, SEV_INFO, L"Encryption", L"Document is encrypted (content cannot be inspected)", L"", where);
        if (n.kind == NK_PART && n.name.size() > 5 && !_wcsicmp(n.name.c_str() + n.name.size() - 5, L".rels")) {
            std::wstring x = DecodeText(n.data);
            for (size_t p = x.find(L"<Relationship "); p != std::wstring::npos; p = x.find(L"<Relationship ", p + 1)) {
                size_t e = x.find(L'>', p);
                if (e == std::wstring::npos) break;
                std::wstring el = x.substr(p, e - p);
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
            }
        }
        if (n.hasData && n.kind != NK_VBA && n.kind != NK_PAYLOAD) ScanText(a, BinaryStrings(n.data), where, false);
    }

    // ---- score + verdict
    int score = 0;
    bool autoRun = false, exec = false;
    for (auto& f : a.findings) {
        score += f.sev == SEV_HIGH ? 30 : f.sev == SEV_MEDIUM ? 10 : f.sev == SEV_LOW ? 3 : 0;
        if (f.category == L"Auto-execution") autoRun = true;
        if (f.sev == SEV_HIGH && (f.category == L"Execution" || f.category == L"Download" || f.category == L"Injection")) exec = true;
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
        else continue;
        gid[i] = g.AddNode(n.name, sub, st, (int)i);
        int p = n.parent;
        while (p >= 0 && gid[p] < 0) p = N[p].parent;
        if (p >= 0) g.AddEdge(gid[p], gid[i]);
    }
    for (auto& f : a.findings)
        if (f.category == L"External reference" && f.sev >= SEV_MEDIUM && g.nodes.size() < 400) {
            int e = g.AddNode(f.title.substr(0, f.title.find(L':')), f.title.substr(f.title.find(L':') + 2), GS_EXTERNAL, -1);
            g.AddEdge(0, e, true);
        }
    g.Layout();

    // ---- macro flow graph: trigger -> auto-exec procs -> callees -> suspicious APIs
    Graph& m = a.macroFlow;
    m.title = L"Macro flow";
    if (!a.procs.empty()) {
        std::vector<char> keep(a.procs.size(), a.procs.size() <= 60);
        if (a.procs.size() > 60) {                 // large projects: only reachable-from-entry or suspicious procedures
            std::vector<int> st;
            for (size_t i = 0; i < a.procs.size(); i++) if (a.procs[i].autoExec || !a.procs[i].apis.empty()) { keep[i] = 1; st.push_back((int)i); }
            while (!st.empty()) { int u = st.back(); st.pop_back(); for (int v : a.procs[u].calls) if (!keep[v]) { keep[v] = 1; st.push_back(v); } }
        }
        int trig = -1;
        for (auto& p : a.procs) if (p.autoExec) { trig = m.AddNode(L"Document opened", L"automatic trigger", GS_TRIGGER, -1); break; }
        std::vector<int> pid(a.procs.size(), -1);
        for (size_t i = 0; i < a.procs.size(); i++) {
            if (!keep[i]) continue;
            const VbaProc& p = a.procs[i];
            pid[i] = m.AddNode(p.name, doc.Get(p.module).name + L" : line " + std::to_wstring(p.line), p.autoExec ? GS_PROC_AUTO : GS_PROC, (int)i);
            if (p.autoExec && trig >= 0) m.AddEdge(trig, pid[i]);
        }
        std::vector<std::pair<std::wstring, int>> apiNodes;
        for (size_t i = 0; i < a.procs.size(); i++) {
            if (pid[i] < 0) continue;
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
                if (id < 0) { id = m.AddNode(api, kw->cat, kw->sev == SEV_HIGH ? GS_API_HIGH : GS_API_MED, -1); apiNodes.push_back({ api, id }); }
                m.AddEdge(pid[i], id);
            }
        }
    }
    m.Layout();
}
