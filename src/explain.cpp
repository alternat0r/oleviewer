// explain.cpp - turns VBA statements into short plain-English explanations.
// Purely lexical: it never evaluates anything. The goal is "what does this line do",
// with extra notes for calls that matter when judging a macro (process start, download,
// file and registry writes, obfuscation tricks).
#include "explain.h"
#include <cwchar>
#include <cwctype>

namespace {
enum TT { T_ID, T_STR, T_NUM, T_OP };
struct Tok { TT t; std::wstring s; };
typedef std::vector<Tok> Toks;

bool Eq(const std::wstring& a, const wchar_t* b) { return !_wcsicmp(a.c_str(), b); }
std::wstring Lower(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }

// Tokenizes one logical line; stops at a comment.
Toks Lex(const std::wstring& s) {
    Toks v;
    size_t i = 0, n = s.size();
    while (i < n) {
        wchar_t c = s[i];
        if (c == L' ' || c == L'\t') { i++; continue; }
        if (c == L'\'') break;
        if (c == L'"') {
            std::wstring t; i++;
            while (i < n) {
                if (s[i] == L'"') { if (i + 1 < n && s[i + 1] == L'"') { t += L'"'; i += 2; continue; } i++; break; }
                t += s[i++];
            }
            v.push_back({ T_STR, t });
            continue;
        }
        if (iswdigit(c) || (c == L'&' && i + 1 < n && (s[i + 1] == L'H' || s[i + 1] == L'h' || s[i + 1] == L'O' || s[i + 1] == L'o') &&
                            i + 2 < n && iswxdigit(s[i + 2]))) {
            size_t b = i; i += c == L'&' ? 2 : 1;
            while (i < n && (iswxdigit(s[i]) || s[i] == L'.')) i++;
            if (i < n && (s[i] == L'&' || s[i] == L'#' || s[i] == L'!' || s[i] == L'%')) i++;
            v.push_back({ T_NUM, s.substr(b, i - b) });
            continue;
        }
        if (iswalpha(c) || c == L'_' || c > 127) {
            size_t b = i;
            while (i < n && (iswalnum(s[i]) || s[i] == L'_' || s[i] > 127)) i++;
            if (i < n && wcschr(L"$%&!#@", s[i]) && !(i + 1 < n && iswalnum(s[i + 1]))) i++;   // type suffix: Chr$
            std::wstring id = s.substr(b, i - b);
            if (v.empty() && Eq(id, L"Rem")) break;
            v.push_back({ T_ID, id });
            continue;
        }
        if (c == L'[') {                            // [escaped identifier]
            size_t e = s.find(L']', i);
            if (e == std::wstring::npos) e = n - 1;
            v.push_back({ T_ID, s.substr(i + 1, e - i - 1) });
            i = e + 1;
            continue;
        }
        std::wstring op(1, c);
        if (i + 1 < n && ((c == L'<' && (s[i + 1] == L'>' || s[i + 1] == L'=')) || (c == L'>' && s[i + 1] == L'=') || (c == L':' && s[i + 1] == L'=')))
            op += s[++i];
        v.push_back({ T_OP, op });
        i++;
    }
    return v;
}

bool IsId(const Toks& t, size_t k, const wchar_t* w) { return k < t.size() && t[k].t == T_ID && Eq(t[k].s, w); }
bool IsOp(const Toks& t, size_t k, const wchar_t* w) { return k < t.size() && t[k].t == T_OP && t[k].s == w; }

// Rebuilds readable source text for tokens [a, b), shortened to about 'max' characters.
std::wstring Text(const Toks& t, size_t a, size_t b, size_t max = 48) {
    std::wstring s;
    for (size_t k = a; k < b && k < t.size(); k++) {
        const Tok& x = t[k];
        bool tight = !s.empty() && (s.back() == L'(' || s.back() == L'.' || (x.t == T_OP && (x.s == L")" || x.s == L"," || x.s == L"." || x.s == L"(")));
        if (x.t == T_OP && x.s == L"(" && k > a && t[k - 1].t == T_OP && t[k - 1].s != L")") tight = false;
        if (!s.empty() && !tight) s += L' ';
        if (x.t == T_STR) { s += L'"'; s += x.s; s += L'"'; } else s += x.s;
        if (s.size() > max) { s.resize(max); s += L"..."; break; }
    }
    return s;
}

// Index of the first top-level occurrence of op in [a, b), or npos.
size_t FindTop(const Toks& t, size_t a, size_t b, const wchar_t* op) {
    int depth = 0;
    for (size_t k = a; k < b && k < t.size(); k++) {
        if (t[k].t != T_OP) continue;
        if (t[k].s == L"(") depth++;
        else if (t[k].s == L")") depth--;
        else if (!depth && t[k].s == op) return k;
    }
    return std::wstring::npos;
}

struct Desc { const wchar_t* name; const wchar_t* text; };

const Desc kProgIds[] = {
    { L"wscript.shell", L"Windows Script Host shell - can run commands and edit the registry" },
    { L"shell.application", L"Windows shell - can launch programs and handle files" },
    { L"scripting.filesystemobject", L"file system access - files and folders" },
    { L"msxml2.xmlhttp", L"HTTP client - can download or upload data" },
    { L"microsoft.xmlhttp", L"HTTP client - can download or upload data" },
    { L"msxml2.serverxmlhttp", L"HTTP client - can download or upload data" },
    { L"winhttp.winhttprequest", L"HTTP client - can download or upload data" },
    { L"adodb.stream", L"binary stream - often used to save downloaded data to disk" },
    { L"msxml2.domdocument", L"XML document - often used for Base64 decoding" },
    { L"microsoft.xmldom", L"XML document - often used for Base64 decoding" },
    { L"outlook.application", L"Outlook automation - can read or send e-mail" },
    { L"internetexplorer.application", L"Internet Explorer automation - can open web pages" },
    { L"schedule.service", L"Task Scheduler - can create scheduled tasks (persistence)" },
    { L"wbemscripting.swbemlocator", L"WMI - system information and process creation" },
    { L"winmgmts:", L"WMI - system information and process creation" },
    { L"wscript.network", L"network information (computer, user, drives)" },
    { L"scripting.dictionary", L"key/value collection" },
    { L"excel.application", L"starts Excel in the background" },
    { L"word.application", L"starts Word in the background" },
    { L"powerpoint.application", L"starts PowerPoint in the background" },
    { L"vbscript.regexp", L"regular expressions" },
};

const Desc kFuncs[] = {          // global functions / statements worth explaining
    { L"shell", L"runs an external program" },
    { L"environ", L"reads environment variable" }, { L"environ$", L"reads environment variable" },
    { L"strreverse", L"reverses text (a common obfuscation trick)" },
    { L"callbyname", L"calls a method by name (hides what is called)" },
    { L"urldownloadtofile", L"downloads a file from the internet" }, { L"urldownloadtofilea", L"downloads a file from the internet" },
    { L"virtualalloc", L"allocates executable memory (code injection)" }, { L"virtualallocex", L"allocates memory in another process (code injection)" },
    { L"rtlmovememory", L"copies raw memory (code injection)" }, { L"writeprocessmemory", L"writes into another process (code injection)" },
    { L"createthread", L"starts code in a new thread (code injection)" }, { L"createremotethread", L"starts code in another process (code injection)" },
    { L"shellexecute", L"launches a program or document" }, { L"shellexecutea", L"launches a program or document" },
    { L"winexec", L"runs an external program" },
    { L"sleep", L"pauses the macro" },
    { L"msgbox", L"shows a message box" }, { L"inputbox", L"asks the user for text" },
    { L"dir", L"checks whether a file or folder exists" }, { L"filelen", L"gets the size of a file" },
    { L"getobject", L"connects to an existing object" },
    { L"sendkeys", L"simulates keystrokes" },
    { L"freefile", L"gets a free file number" },
    { L"timer", L"seconds since midnight" },
};

const Desc kMembers[] = {        // obj.Member
    { L"run", L"runs a program or macro" },
    { L"exec", L"runs a command and captures its output" },
    { L"shellexecute", L"launches a program or document" },
    { L"regwrite", L"writes to the Windows registry" }, { L"regread", L"reads the Windows registry" }, { L"regdelete", L"deletes a registry value" },
    { L"send", L"sends the request over the network" },
    { L"responsebody", L"uses the downloaded data" }, { L"responsetext", L"uses the downloaded text" },
    { L"write", L"writes data" }, { L"save", L"saves the document" }, { L"close", L"closes it" },
    { L"savetofile", L"saves data to a file on disk" }, { L"loadfromfile", L"loads a file into memory" },
    { L"createtextfile", L"creates a text file" }, { L"opentextfile", L"opens a text file" },
    { L"copyfile", L"copies a file" }, { L"deletefile", L"deletes a file" }, { L"movefile", L"moves a file" },
    { L"createfolder", L"creates a folder" }, { L"deletefolder", L"deletes a folder" },
    { L"getspecialfolder", L"gets a system folder path (e.g. Temp)" },
    { L"expandenvironmentstrings", L"expands %VARIABLES% in a path" },
    { L"execquery", L"runs a WMI query" },
    { L"navigate", L"opens a web page" },
    { L"sendkeys", L"simulates keystrokes" },
    { L"addfromstring", L"inserts code into a VBA project (self-modification)" },
    { L"addfromfile", L"imports code into a VBA project (self-modification)" },
    { L"insertlines", L"inserts code into a VBA module (self-modification)" },
    { L"deletelines", L"removes code from a VBA module" },
    { L"vbproject", L"accesses the VBA project itself" },
    { L"nodetypedvalue", L"decoded binary value (Base64 / hex decoding)" },
    { L"saveas", L"saves the document under a new name" }, { L"saveas2", L"saves the document under a new name" },
    { L"printout", L"prints the document" },
    { L"quit", L"closes the application" },
    { L"ontime", L"schedules a macro to run later" },
    { L"wait", L"waits until a given time" },
};

const wchar_t* Lookup(const Desc* d, size_t n, const std::wstring& name) {
    for (size_t i = 0; i < n; i++) if (Eq(name, d[i].name)) return d[i].text;
    return nullptr;
}
#define LOOKUP(tab, s) Lookup(tab, sizeof(tab) / sizeof(tab[0]), s)

const wchar_t* ProgIdDesc(const std::wstring& prog) {
    std::wstring p = Lower(prog);
    for (auto& d : kProgIds) if (p.compare(0, wcslen(d.name), d.name) == 0) return d.text;
    return nullptr;
}

std::wstring AutoExecEvent(const std::wstring& name) {
    static const Desc ev[] = {
        { L"autoopen", L"the document is opened" }, { L"document_open", L"the document is opened" },
        { L"autoclose", L"the document is closed" }, { L"document_close", L"the document is closed" },
        { L"autonew", L"a new document is created from this template" }, { L"document_new", L"a new document is created from this template" },
        { L"autoexec", L"Word starts" }, { L"autoexit", L"Word exits" },
        { L"auto_open", L"the workbook is opened" }, { L"workbook_open", L"the workbook is opened" },
        { L"auto_close", L"the workbook is closed" }, { L"workbook_beforeclose", L"the workbook is about to close" },
        { L"workbook_activate", L"the workbook is activated" }, { L"document_contentcontrolonenter", L"a content control is entered" },
    };
    if (const wchar_t* e = LOOKUP(ev, name)) return std::wstring(L"runs automatically when ") + e;
    size_t u = name.rfind(L'_');
    if (u == std::wstring::npos || u == 0) return L"";
    std::wstring obj = name.substr(0, u), evt = name.substr(u + 1);
    static const wchar_t* sneaky[] = { L"Layout", L"Painted", L"Resize", L"GotFocus", L"MouseMove", L"Initialize", nullptr };
    static const wchar_t* normal[] = { L"Click", L"DblClick", L"Change", L"Terminate", L"Activate", L"Deactivate", L"LostFocus",
                                       L"KeyPress", L"KeyDown", L"KeyUp", L"MouseDown", L"MouseUp", L"BeforeSave", L"BeforePrint",
                                       L"SelectionChange", L"Calculate", L"AfterSave", L"Open", L"Close", L"New", nullptr };
    for (int i = 0; sneaky[i]; i++)
        if (Eq(evt, sneaky[i])) return L"event handler: runs when " + obj + L" raises " + evt + L" (can fire without user action)";
    for (int i = 0; normal[i]; i++)
        if (Eq(evt, normal[i])) return L"event handler: runs when " + obj + L" raises " + evt;
    return L"";
}

int ParseNum(const std::wstring& s, bool& ok) {
    ok = false;
    if (s.empty()) return 0;
    wchar_t* e = nullptr;
    long v = (s.size() > 2 && s[0] == L'&' && (s[1] == L'H' || s[1] == L'h')) ? wcstol(s.c_str() + 2, &e, 16) : wcstol(s.c_str(), &e, 10);
    ok = e && (*e == 0 || *e == L'&' || *e == L'%');
    return (int)v;
}

// Notes about notable calls / literals anywhere in the line.
void ScanNotes(const Toks& t, std::vector<std::wstring>& notes) {
    auto add = [&](const std::wstring& s) { for (auto& x : notes) if (x == s) return; if (notes.size() < 4) notes.push_back(s); };
    std::wstring decoded;
    for (size_t k = 0; k < t.size(); k++) {
        const Tok& x = t[k];
        bool member = k > 0 && IsOp(t, k - 1, L".");
        if (x.t == T_ID) {
            std::wstring lo = Lower(x.s);
            if (!member && (lo == L"chr" || lo == L"chrw" || lo == L"chr$" || lo == L"chrw$" || lo == L"chrb") && IsOp(t, k + 1, L"(")) {
                bool ok = false;
                int v = k + 2 < t.size() && t[k + 2].t == T_NUM && IsOp(t, k + 3, L")") ? ParseNum(t[k + 2].s, ok) : 0;
                if (ok && v >= 32 && v < 0xFFFF) decoded += (wchar_t)v;
                else add(L"builds characters from codes");
                continue;
            }
            if (!member && (lo == L"createobject" || lo == L"getobject") && IsOp(t, k + 1, L"(") && k + 2 < t.size() && t[k + 2].t == T_STR) {
                const wchar_t* d = ProgIdDesc(t[k + 2].s);
                add(std::wstring(lo == L"createobject" ? L"creates " : L"connects to ") + t[k + 2].s + (d ? std::wstring(L" (") + d + L")" : L""));
                continue;
            }
            if (!member && (lo == L"environ" || lo == L"environ$") && k + 2 < t.size() && t[k + 2].t == T_STR) { add(L"reads environment variable " + t[k + 2].s); continue; }
            if (const wchar_t* d = member ? LOOKUP(kMembers, x.s) : LOOKUP(kFuncs, x.s)) {
                if (member && lo == L"open") continue;
                add(d);
            }
            if (member && lo == L"open") {
                for (size_t j = k + 1; j < t.size() && j < k + 4; j++)
                    if (t[j].t == T_STR && (Eq(t[j].s, L"GET") || Eq(t[j].s, L"POST"))) { add(L"prepares an HTTP " + t[j].s + L" request"); break; }
            }
        } else if (x.t == T_STR) {
            std::wstring lo = Lower(x.s);
            if (lo.find(L"powershell") != std::wstring::npos) add(L"starts PowerShell");
            if (lo.find(L"cmd.exe") != std::wstring::npos || lo.find(L"cmd /c") != std::wstring::npos) add(L"runs a command-prompt command");
            if (lo.find(L"http://") != std::wstring::npos || lo.find(L"https://") != std::wstring::npos || lo.find(L"ftp://") != std::wstring::npos) add(L"contains a web address");
            if (lo.find(L"-enc") != std::wstring::npos && lo.find(L"powershell") != std::wstring::npos) add(L"encoded PowerShell command");
            if (lo.find(L"currentversion\\run") != std::wstring::npos) add(L"autostart registry key (persistence)");
            if (lo.find(L"schtasks") != std::wstring::npos) add(L"creates a scheduled task");
            if (lo == L"bin.base64") add(L"Base64 decoding");
            if (lo.find(L"winmgmts") != std::wstring::npos) add(L"uses WMI");
            static const wchar_t* exts[] = { L".exe", L".dll", L".scr", L".bat", L".cmd", L".vbs", L".ps1", L".hta", L".js", L".jar", nullptr };
            for (int e = 0; exts[e]; e++) {
                size_t p = lo.find(exts[e]);
                if (p != std::wstring::npos && (p + wcslen(exts[e]) == lo.size() || !iswalnum(lo[p + wcslen(exts[e])]))) {
                    add(L"refers to an executable or script file"); break;
                }
            }
        }
    }
    if (!decoded.empty()) add(L"Chr codes spell \"" + decoded + L"\"");
}

std::wstring Lc1(std::wstring s) { if (!s.empty()) s[0] = (wchar_t)towlower(s[0]); return s; }

std::wstring Statement(const Toks& t, size_t a);

std::wstring Assignment(const Toks& t, size_t a, size_t eq, bool isSet) {
    std::wstring lhs = Text(t, a, eq, 40);
    size_t r = eq + 1, n = t.size();
    if (r >= n) return L"Assigns " + lhs;
    std::wstring lhsLo = Lower(lhs);
    if (lhsLo == L"application.displayalerts" || lhsLo.find(L".displayalerts") != std::wstring::npos)
        return IsId(t, r, L"False") ? L"Hides Office warning dialogs" : L"Restores Office warning dialogs";
    if (lhsLo.find(L"screenupdating") != std::wstring::npos)
        return IsId(t, r, L"False") ? L"Freezes the screen while the macro runs" : L"Turns screen updates back on";
    if (lhsLo.find(L"enableevents") != std::wstring::npos)
        return IsId(t, r, L"False") ? L"Turns off event macros" : L"Turns event macros back on";
    if (lhsLo.find(L".visible") != std::wstring::npos)
        return IsId(t, r, L"False") ? L"Hides " + lhs.substr(0, lhs.size() - 8) : L"Shows " + lhs.substr(0, lhs.size() - 8);
    if (isSet) {
        if (IsId(t, r, L"Nothing")) return L"Releases the object in " + lhs;
        if (IsId(t, r, L"New")) return L"Creates a new " + Text(t, r + 1, n, 30) + L" in " + lhs;
        if (IsId(t, r, L"CreateObject") && r + 2 < n && t[r + 2].t == T_STR) {
            const wchar_t* d = ProgIdDesc(t[r + 2].s);
            return L"Creates " + t[r + 2].s + (d ? std::wstring(L" (") + d + L")" : L"") + L" and keeps it in " + lhs;
        }
        if (IsId(t, r, L"GetObject")) return L"Connects to an existing object and keeps it in " + lhs;
        return L"Makes " + lhs + L" refer to " + Text(t, r, n, 36);
    }
    if (r + 1 == n) {
        if (t[r].t == T_STR) return L"Sets " + lhs + L" to the text \"" + (t[r].s.size() > 40 ? t[r].s.substr(0, 40) + L"..." : t[r].s) + L"\"";
        return L"Sets " + lhs + L" to " + t[r].s;
    }
    // x = x & ... / x = x + ...
    size_t m = r;
    while (m < n && !IsOp(t, m, L"&") && !IsOp(t, m, L"+")) m++;
    if (m < n && Text(t, r, m, 200) == Text(t, a, eq, 200))
        return (IsOp(t, m, L"&") ? L"Appends to " : L"Adds to ") + lhs;
    if (FindTop(t, r, n, L"&") != std::wstring::npos) return L"Builds text into " + lhs;
    if (t[r].t == T_ID && IsOp(t, r + 1, L"(") && FindTop(t, r + 2, n, L")") == n - 1)
        return L"Stores the result of " + t[r].s + L"(...) in " + lhs;
    return L"Sets " + lhs + L" = " + Text(t, r, n, 40);
}

std::wstring Statement(const Toks& t, size_t a) {
    size_t n = t.size();
    if (a >= n) return L"";
    // label "Name:" at line start
    if (a == 0 && t[0].t == T_ID && IsOp(t, 1, L":") && n == 2) return L"Label " + t[0].s + L" (a jump target)";
    if (t[a].t == T_NUM && a == 0) return n == 1 ? L"Line number " + t[0].s : Statement(t, 1);

    // modifiers
    size_t k = a;
    bool mod = false, isStatic = false;
    while (k < n && (IsId(t, k, L"Public") || IsId(t, k, L"Private") || IsId(t, k, L"Friend") || IsId(t, k, L"Global") || IsId(t, k, L"Static"))) {
        if (IsId(t, k, L"Static")) isStatic = true;
        mod = true; k++;
    }
    if (k >= n) return L"";
    const std::wstring& w = t[k].s;

    if (t[k].t == T_ID && (Eq(w, L"Sub") || Eq(w, L"Function") || Eq(w, L"Property"))) {
        size_t nm = k + 1;
        std::wstring what = Eq(w, L"Sub") ? L"procedure" : Eq(w, L"Function") ? L"function" : L"property";
        if (Eq(w, L"Property") && nm < n) { what = L"property " + Lower(t[nm].s); nm++; }
        if (nm >= n) return L"";
        std::wstring name = t[nm].s, s = L"Start of " + what + L" " + name;
        size_t open = nm + 1, close = FindTop(t, open + 1, n, L")");
        if (IsOp(t, open, L"(") && close != std::wstring::npos && close > open + 1) {
            std::wstring args;
            int count = 0;
            for (size_t j = open + 1; j < close; j++) {
                if (t[j].t != T_ID || IsId(t, j, L"ByVal") || IsId(t, j, L"ByRef") || IsId(t, j, L"Optional") || IsId(t, j, L"ParamArray")) continue;
                if (j > open + 1 && IsId(t, j - 1, L"As")) continue;
                if (IsId(t, j, L"As")) continue;
                if (count++ < 4) args += (args.empty() ? L"" : L", ") + t[j].s;
            }
            if (!args.empty()) s += L" (takes " + args + (count > 4 ? L", ..." : L"") + L")";
        }
        std::wstring ev = AutoExecEvent(name);
        if (!ev.empty()) s += L" - " + ev;
        if (isStatic) s += L"; its variables keep their values between calls";
        return s;
    }
    if (t[k].t == T_ID && Eq(w, L"Declare")) {
        size_t j = k + 1;
        if (IsId(t, j, L"PtrSafe")) j++;
        j++;                                         // Function / Sub
        std::wstring fn = j < n ? t[j].s : L"", lib, alias;
        for (size_t q = j; q + 1 < n; q++) {
            if (IsId(t, q, L"Lib") && t[q + 1].t == T_STR) lib = t[q + 1].s;
            if (IsId(t, q, L"Alias") && t[q + 1].t == T_STR) alias = t[q + 1].s;
        }
        std::wstring s = L"Imports Windows API function " + fn + (alias.empty() ? L"" : L" (" + alias + L")") + L" from " + lib;
        if (const wchar_t* d = LOOKUP(kFuncs, alias.empty() ? fn : alias)) s += std::wstring(L" - ") + d;
        else if (const wchar_t* d2 = LOOKUP(kFuncs, fn)) s += std::wstring(L" - ") + d2;
        return s;
    }
    if (t[k].t == T_ID && (Eq(w, L"Dim") || (mod && !Eq(w, L"Const") && !Eq(w, L"Type") && !Eq(w, L"Enum") && !Eq(w, L"Event")))) {
        size_t j = Eq(w, L"Dim") ? k + 1 : k;
        if (IsId(t, j, L"WithEvents")) j++;
        std::wstring vars;
        int count = 0, depth = 0;
        bool expectName = true;
        for (; j < n; j++) {
            if (IsOp(t, j, L"(")) depth++;
            else if (IsOp(t, j, L")")) depth--;
            else if (!depth && IsOp(t, j, L",")) expectName = true;
            else if (!depth && expectName && t[j].t == T_ID) {
                std::wstring v = t[j].s;
                if (IsOp(t, j + 1, L"(")) v += L"()";
                size_t as = j + 1;
                while (as < n && !IsId(t, as, L"As") && !IsOp(t, as, L",")) as++;
                if (IsId(t, as, L"As") && as + 1 < n) v += L" (" + (IsId(t, as + 1, L"New") && as + 2 < n ? L"new " + t[as + 2].s : t[as + 1].s) + L")";
                if (count++ < 4) vars += (vars.empty() ? L"" : L", ") + v;
                expectName = false;
            }
        }
        if (vars.empty()) return L"";
        return (count > 1 ? L"Declares variables " : L"Declares variable ") + vars + (count > 4 ? L", ..." : L"") +
               (Eq(w, L"Dim") || IsId(t, a, L"Static") ? L"" : IsId(t, a, L"Private") ? L" (visible in this module only)" : L" (visible to other modules)");
    }
    if (Eq(w, L"Const")) {
        size_t eq = FindTop(t, k, n, L"=");
        return L"Defines constant " + (k + 1 < n ? t[k + 1].s : L"") + (eq != std::wstring::npos ? L" = " + Text(t, eq + 1, n, 40) : L"");
    }
    if (Eq(w, L"Type") && k + 1 < n) return L"Defines a custom data type " + t[k + 1].s;
    if (Eq(w, L"Enum") && k + 1 < n) return L"Defines a list of named constants " + t[k + 1].s;
    if (Eq(w, L"Event") && k + 1 < n) return L"Declares event " + t[k + 1].s;
    if (mod) return L"";

    if (IsOp(t, k, L".") && k + 1 < n && t[k + 1].t == T_ID) {          // .Member inside a With block
        if (FindTop(t, k, n, L"=") != std::wstring::npos) return L"Sets ." + t[k + 1].s + L" of the With object";
        if (const wchar_t* d = LOOKUP(kMembers, t[k + 1].s)) return std::wstring(1, (wchar_t)towupper(d[0])) + (d + 1) + L" (With object)";
        return L"Calls ." + t[k + 1].s + L" of the With object";
    }
    if (t[k].t != T_ID) return L"";
    if (Eq(w, L"Attribute")) {
        if (IsId(t, k + 1, L"VB_Name") && k + 3 < n) return L"Module name is \"" + t[k + 3].s + L"\" (hidden attribute, not shown in the VBA editor)";
        return L"Hidden module attribute (not shown in the VBA editor)";
    }
    if (Eq(w, L"VERSION") || Eq(w, L"BEGIN") || Eq(w, L"MultiUse")) return L"Class module header (hidden in the VBA editor)";
    if (Eq(w, L"Option")) {
        if (IsId(t, k + 1, L"Explicit")) return L"Every variable must be declared before use";
        if (IsId(t, k + 1, L"Compare")) return L"Text comparisons are " + std::wstring(IsId(t, k + 2, L"Text") ? L"case-insensitive" : L"case-sensitive");
        if (IsId(t, k + 1, L"Base")) return L"Arrays start at index " + (k + 2 < n ? t[k + 2].s : L"0");
        if (IsId(t, k + 1, L"Private")) return L"This module's public items are hidden from other projects";
        return L"";
    }
    if (Eq(w, L"End")) {
        if (k + 1 >= n) return L"Stops the macro completely";
        static const Desc ends[] = { { L"sub", L"End of procedure" }, { L"function", L"End of function" }, { L"property", L"End of property" },
                                     { L"if", L"End of the condition" }, { L"select", L"End of the choice" }, { L"with", L"End of the With block" },
                                     { L"type", L"End of the type" }, { L"enum", L"End of the list" } };
        const wchar_t* d = LOOKUP(ends, t[k + 1].s);
        return d ? d : L"";
    }
    if (Eq(w, L"Exit")) {
        if (IsId(t, k + 1, L"Sub") || IsId(t, k + 1, L"Function") || IsId(t, k + 1, L"Property")) return L"Leaves the procedure early";
        return L"Leaves the loop early";
    }
    if (Eq(w, L"If") || Eq(w, L"ElseIf")) {
        size_t th = k + 1;
        while (th < n && !IsId(t, th, L"Then")) th++;
        std::wstring cond = Text(t, k + 1, th, 48);
        std::wstring head = Eq(w, L"If") ? L"If " : L"Otherwise, if ";
        if (th + 1 < n) {                          // single-line If ... Then statement
            std::wstring inner = Statement(t, th + 1);
            return head + cond + L": " + (inner.empty() ? Text(t, th + 1, n, 40) : Lc1(inner));
        }
        return head + cond + L" ...";
    }
    if (Eq(w, L"Else")) return L"Otherwise ...";
    if (Eq(w, L"Select")) return L"Chooses what to do based on " + Text(t, k + 2, n, 40);
    if (Eq(w, L"Case")) return IsId(t, k + 1, L"Else") ? L"In every other case ..." : L"When it is " + Text(t, k + 1, n, 40) + L" ...";
    if (Eq(w, L"For")) {
        if (IsId(t, k + 1, L"Each")) {
            size_t in = k + 2;
            while (in < n && !IsId(t, in, L"In")) in++;
            return L"Repeats for every " + Text(t, k + 2, in, 20) + L" in " + Text(t, in + 1, n, 36);
        }
        size_t eq = FindTop(t, k, n, L"="), to = k;
        while (to < n && !IsId(t, to, L"To")) to++;
        size_t st = to;
        while (st < n && !IsId(t, st, L"Step")) st++;
        if (eq == std::wstring::npos || to >= n) return L"Loop";
        return L"Repeats with " + Text(t, k + 1, eq, 20) + L" counting from " + Text(t, eq + 1, to, 20) + L" to " + Text(t, to + 1, st, 20) +
               (st < n ? L" in steps of " + Text(t, st + 1, n, 12) : L"");
    }
    if (Eq(w, L"Next")) return L"Next round of the loop";
    if (Eq(w, L"Do")) {
        if (IsId(t, k + 1, L"While")) return L"Repeats while " + Text(t, k + 2, n, 48);
        if (IsId(t, k + 1, L"Until")) return L"Repeats until " + Text(t, k + 2, n, 48);
        return L"Start of a loop";
    }
    if (Eq(w, L"Loop")) {
        if (IsId(t, k + 1, L"While")) return L"Loops again while " + Text(t, k + 2, n, 48);
        if (IsId(t, k + 1, L"Until")) return L"Loops again until " + Text(t, k + 2, n, 48);
        return L"End of the loop";
    }
    if (Eq(w, L"While")) return L"Repeats while " + Text(t, k + 1, n, 48);
    if (Eq(w, L"Wend")) return L"End of the loop";
    if (Eq(w, L"With")) return L"Lines starting with '.' below refer to " + Text(t, k + 1, n, 40);
    if (Eq(w, L"On")) {
        if (IsId(t, k + 1, L"Error")) {
            if (IsId(t, k + 2, L"Resume")) return L"Ignores errors from here on (failures stay hidden)";
            if (IsId(t, k + 2, L"GoTo") && k + 3 < n && t[k + 3].s == L"0") return L"Restores normal error handling";
            if (IsId(t, k + 2, L"GoTo") && k + 3 < n) return L"On an error, jumps to " + t[k + 3].s;
        }
        return L"";
    }
    if (Eq(w, L"Resume")) return IsId(t, k + 1, L"Next") ? L"Continues after the line that failed" : L"Retries / continues after an error";
    if (Eq(w, L"GoTo") && k + 1 < n) return L"Jumps to " + t[k + 1].s;
    if (Eq(w, L"GoSub") && k + 1 < n) return L"Runs the code at " + t[k + 1].s + L" and comes back";
    if (Eq(w, L"Return")) return L"Goes back to where GoSub was used";
    if (Eq(w, L"ReDim")) return L"Resizes array " + Text(t, IsId(t, k + 1, L"Preserve") ? k + 2 : k + 1, n, 36) +
                                (IsId(t, k + 1, L"Preserve") ? L" (keeping its contents)" : L"");
    if (Eq(w, L"Erase")) return L"Clears array " + Text(t, k + 1, n, 30);
    if (Eq(w, L"Open")) {
        size_t f = k + 1;
        while (f < n && !IsId(t, f, L"For")) f++;
        std::wstring mode = f + 1 < n ? Lower(t[f + 1].s) : L"";
        std::wstring how = mode == L"output" ? L"writing" : mode == L"append" ? L"appending" : mode == L"binary" ? L"binary access" :
                           mode == L"random" ? L"random access" : L"reading";
        size_t as = f;
        while (as < n && !IsId(t, as, L"As")) as++;
        return L"Opens file " + Text(t, k + 1, f, 40) + L" for " + how + (as + 1 < n ? L" as " + Text(t, as + 1, n, 8) : L"");
    }
    if (Eq(w, L"Close")) return k + 1 < n ? L"Closes file " + Text(t, k + 1, n, 20) : L"Closes all open files";
    if ((Eq(w, L"Print") || Eq(w, L"Write") || Eq(w, L"Put")) && IsOp(t, k + 1, L"#")) return L"Writes data to file #" + (k + 2 < n ? t[k + 2].s : L"");
    if ((Eq(w, L"Get") || Eq(w, L"Input")) && IsOp(t, k + 1, L"#")) return L"Reads data from file #" + (k + 2 < n ? t[k + 2].s : L"");
    if (Eq(w, L"Line") && IsId(t, k + 1, L"Input")) return L"Reads a line of text from a file";
    if (Eq(w, L"Kill")) return L"Deletes file " + Text(t, k + 1, n, 40);
    if (Eq(w, L"FileCopy")) { size_t c = FindTop(t, k + 1, n, L","); return L"Copies file " + Text(t, k + 1, c, 30) + L" to " + Text(t, c + 1, n, 30); }
    if (Eq(w, L"MkDir")) return L"Creates folder " + Text(t, k + 1, n, 40);
    if (Eq(w, L"RmDir")) return L"Removes folder " + Text(t, k + 1, n, 40);
    if (Eq(w, L"ChDir")) return L"Changes the current folder to " + Text(t, k + 1, n, 40);
    if (Eq(w, L"Name") && FindTop(t, k + 1, n, L"=") == std::wstring::npos) return L"Renames / moves a file";
    if (Eq(w, L"Debug") && IsOp(t, k + 1, L".")) return L"Prints to the Immediate window (debug output, nothing visible to the user)";
    if (Eq(w, L"DoEvents")) return L"Lets Windows process pending events";
    if (Eq(w, L"Randomize")) return L"Seeds the random number generator";
    if (Eq(w, L"Beep")) return L"Plays a beep";
    if (Eq(w, L"Stop")) return L"Pauses in the debugger";
    if (Eq(w, L"AppActivate")) return L"Brings a window to the front";
    if (Eq(w, L"Unload")) return L"Closes form " + Text(t, k + 1, n, 30);
    if (Eq(w, L"Load")) return L"Loads form " + Text(t, k + 1, n, 30);
    if (Eq(w, L"Let")) { size_t eq = FindTop(t, k + 1, n, L"="); if (eq != std::wstring::npos) return Assignment(t, k + 1, eq, false); }
    if (Eq(w, L"Set"))  { size_t eq = FindTop(t, k + 1, n, L"="); if (eq != std::wstring::npos) return Assignment(t, k + 1, eq, true); }
    if (Eq(w, L"Call")) return L"Calls " + Text(t, k + 1, IsOp(t, k + 2, L"(") ? k + 2 : n, 40);

    size_t eq = FindTop(t, k, n, L"=");
    if (eq != std::wstring::npos && eq > k) return Assignment(t, k, eq, false);

    // procedure / method call statement: Name args, obj.Method args, Func(...).Method args
    size_t j = k;
    std::wstring last = t[k].s;
    for (;;) {
        size_t q = j + 1;
        if (IsOp(t, q, L"(")) {                    // skip a call's argument list: CreateObject("x").Run
            int d = 0;
            for (; q < n; q++) { if (IsOp(t, q, L"(")) d++; else if (IsOp(t, q, L")") && --d == 0) { q++; break; } }
        }
        if (IsOp(t, q, L".") && q + 1 < n && t[q + 1].t == T_ID) { j = q + 1; last = t[j].s; }
        else break;
    }
    if (j > k && Eq(last, L"Open"))
        for (size_t s = j + 1; s < n && s < j + 4; s++)
            if (t[s].t == T_STR && (Eq(t[s].s, L"GET") || Eq(t[s].s, L"POST")))
                return L"Prepares an HTTP " + t[s].s + L" request (" + Text(t, k, j + 1, 30) + L")";
    if (Eq(last, L"MsgBox") || Eq(t[k].s, L"MsgBox")) return L"Shows a message box: " + Text(t, j + 1, n, 40);
    if (Eq(t[k].s, L"Shell")) return L"Runs an external program: " + Text(t, k + 1, n, 48);
    if (j > k) {
        if (const wchar_t* d = LOOKUP(kMembers, last)) return std::wstring(1, (wchar_t)towupper(d[0])) + (d + 1) + L" (" + Text(t, k, j + 1, 30) + L")";
        return L"Calls " + Text(t, k, j + 1, 40);
    }
    if (const wchar_t* d = LOOKUP(kFuncs, last)) return std::wstring(1, (wchar_t)towupper(d[0])) + (d + 1);
    return L"Runs procedure " + last;
}
} // namespace

std::vector<std::wstring> ExplainVbaLines(const std::vector<std::wstring>& lines, const std::map<size_t, LineNote>* extra) {
    std::vector<std::wstring> out(lines.size());
    std::wstring curFn;                              // function being defined: "Name = x" sets its result
    for (size_t i = 0; i < lines.size(); i++) {
        // join " _" continuation lines into one logical statement
        std::wstring logical;
        size_t j = i;
        for (;; j++) {
            std::wstring l = lines[j];
            while (!l.empty() && (l.back() == L' ' || l.back() == L'\t')) l.pop_back();
            bool cont = l.size() >= 2 && l.back() == L'_' && (l[l.size() - 2] == L' ' || l[l.size() - 2] == L'\t');
            if (cont) l.pop_back();
            logical += l;
            if (!cont || j + 1 >= lines.size()) break;
            logical += L' ';
        }
        Toks t = Lex(logical);
        const LineNote* ln = nullptr;
        if (extra) { auto f = extra->find(i); if (f != extra->end()) ln = &f->second; }
        if (ln && ln->junk) { out[i] = ln->text; i = j; continue; }
        if (!t.empty()) {
            std::wstring s = ln ? ln->text : Statement(t, 0);
            if (s.compare(0, 18, L"Start of function ") == 0 || s.compare(0, 18, L"Start of property ") == 0) {
                for (size_t k = 0; k + 1 < t.size(); k++)
                    if (IsId(t, k, L"Function") || IsId(t, k, L"Get")) { curFn = t[k + 1].s; break; }
            } else if (IsId(t, 0, L"End") && (IsId(t, 1, L"Function") || IsId(t, 1, L"Property"))) curFn.clear();
            else if (!ln && !curFn.empty() && t[0].t == T_ID && Eq(t[0].s, curFn.c_str()) && IsOp(t, 1, L"="))
                s = L"Returns " + Text(t, 2, t.size(), 40) + L" as the result of " + curFn;
            std::vector<std::wstring> notes;
            ScanNotes(t, notes);
            std::wstring ls = Lower(s);
            for (auto& n : notes) {
                std::wstring ln = Lower(n);
                if ((ls.compare(0, 8, L"creates ") == 0 || ls.compare(0, 12, L"connects to ") == 0) &&
                    (ln.compare(0, 8, L"creates ") == 0 || ln.compare(0, 12, L"connects to ") == 0)) {   // ProgID already described?
                    size_t a = ln.find(L' ', ln[0] == L'c' && ln[1] == L'r' ? 0 : 9) + 1, b = ln.find(L" (", a);
                    if (ls.find(ln.substr(a, b == std::wstring::npos ? std::wstring::npos : b - a)) != std::wstring::npos) continue;
                }
                if (s.empty()) s = std::wstring(1, (wchar_t)towupper(n[0])) + n.substr(1);
                else if (ls.find(ln) == std::wstring::npos) s += L"; " + n;
            }
            out[i] = s;
        }
        i = j;
    }
    return out;
}
