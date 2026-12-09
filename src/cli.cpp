// cli.cpp - command line interface
#include <windows.h>
#include "cli.h"
#include "render.h"
#include "deobf.h"
#include "report.h"
#include "setup.h"
#include <cstdio>
#include <memory>

// ------------------------------------------------------------------ output
namespace {
struct Out {
    HANDLE h = nullptr;
    bool console = false, color = false;
    std::string buf;

    void Init(int colorOpt, bool alloc = true) {    // colorOpt: -1 auto, 0 off, 1 on
        h = GetStdHandle(STD_OUTPUT_HANDLE);
        bool attached = false;
        if (!h || h == INVALID_HANDLE_VALUE) {
            // GUI-subsystem build started from a console: borrow the parent's console.
            if (AttachConsole(ATTACH_PARENT_PROCESS) || (alloc && AllocConsole())) {
                h = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                attached = true;
            }
        }
        DWORD mode;
        console = h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode);
        if (console && colorOpt != 0)
            color = SetConsoleMode(h, mode | 0x0004 /*ENABLE_VIRTUAL_TERMINAL_PROCESSING*/) != 0;
        if (colorOpt == 1) color = true;
        if (attached && console) Write(L"\n");     // the parent's prompt is already on screen
    }
    bool Usable() const { return h && h != INVALID_HANDLE_VALUE; }   // console, file or pipe
    void Write(const std::wstring& s) {
        if (!h || h == INVALID_HANDLE_VALUE || s.empty()) return;
        int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
        size_t o = buf.size();
        buf.resize(o + n);
        WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), &buf[o], n, nullptr, nullptr);
        if (buf.size() > 64 * 1024) Flush();
    }
    void Flush() {
        if (buf.empty()) return;
        DWORD w;
        if (console) {
            UINT old = GetConsoleOutputCP();
            SetConsoleOutputCP(CP_UTF8);
            WriteFile(h, buf.data(), (DWORD)buf.size(), &w, nullptr);
            SetConsoleOutputCP(old);
        } else WriteFile(h, buf.data(), (DWORD)buf.size(), &w, nullptr);
        buf.clear();
    }
    void Line(const Line& l) {
        if (!color) { Write(l.text); Write(L"\n"); return; }
        static const wchar_t* ansi[C_COUNT] = {
            L"0", L"94", L"33", L"32", L"95", L"96", L"93", L"90",
            L"36", L"37", L"90", L"33", L"32", L"90", L"91;1", L"35" };
        size_t pos = 0;
        std::wstring s;
        for (auto& sp : l.spans) {
            if (sp.start > pos) s += l.text.substr(pos, sp.start - pos);
            s += L"\x1b["; s += ansi[sp.color]; s += L'm';
            s += l.text.substr(sp.start, sp.len);
            s += L"\x1b[0m";
            pos = sp.start + sp.len;
        }
        if (pos < l.text.size()) s += l.text.substr(pos);
        Write(s); Write(L"\n");
    }
} out;

void Err(const std::wstring& s) { out.Write(L"error: " + s + L"\n"); }

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t b[512];
    va_list a; va_start(a, f); _vsnwprintf_s(b, 512, _TRUNCATE, f, a); va_end(a);
    return b;
}

void Usage() { out.Write(CliUsage()); }

// First use: show the usage terms and record acceptance in the INI file.
bool Disclaimer(bool acceptFlag) {
    if (DisclaimerAccepted()) return true;
    std::wstring t = DisclaimerText();
    if (!g_cliConsoleBinary && !acceptFlag) {       // GUI build: a message box works with or without a console
        if (MessageBoxW(nullptr, (t + L"\r\n\r\nDo you accept these terms?").c_str(), L"OleViewer - Disclaimer",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST) != IDYES) { Err(L"the usage terms were not accepted"); return false; }
        SetDisclaimerAccepted();
        return true;
    }
    std::wstring plain;
    for (wchar_t c : t) if (c != L'\r') plain += c;
    out.Write(L"OleViewer - Disclaimer\n\n" + plain + L"\n\n");
    if (acceptFlag) { SetDisclaimerAccepted(); out.Write(L"Accepted (--accept-disclaimer).\n\n"); return true; }
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD m;
    if (in && in != INVALID_HANDLE_VALUE && GetConsoleMode(in, &m)) {
        out.Write(L"Type 'yes' to accept: ");
        out.Flush();
        wchar_t b[64] = {};
        DWORD rd = 0;
        ReadConsoleW(in, b, 63, &rd, nullptr);
        std::wstring ans(b, rd);
        while (!ans.empty() && (ans.back() == L'\n' || ans.back() == L'\r' || ans.back() == L' ')) ans.pop_back();
        if (!_wcsicmp(ans.c_str(), L"yes") || !_wcsicmp(ans.c_str(), L"y")) { SetDisclaimerAccepted(); out.Write(L"\n"); return true; }
        Err(L"the usage terms were not accepted");
        return false;
    }
    Err(L"not accepted yet - run once with --accept-disclaimer, or interactively, to accept these terms");
    return false;
}
} // namespace

std::wstring CliUsage() {
    return std::wstring(
        L"OleViewer " OLEVIEW_VERSION L" - view and extract OLE content of Microsoft Office documents\n"
        L"Supports: .doc .xls .ppt .msg (OLE/CFB), .docx .xlsx .pptx .docm .xlsm (OOXML), .rtf\n\n"
        L"Usage:\n"
        L"  oleviewer [file]                         open the GUI\n"
        L"  oleviewer list    <file>                 list all streams / parts / objects (tree)\n"
        L"  oleviewer info    <file> <path>          details for one node\n"
        L"  oleviewer dump    <file> <path> [-m mode] print content; mode = auto|hex|text|xml|vba|strings\n"
        L"  oleviewer vba     <file> [--explain]     print all VBA macro source code\n"
        L"                                         (also Excel 4.0 / XLM macro sheets, decoded from the workbook)\n"
        L"                                         --explain adds a plain-English comment to each statement\n"
        L"                     [--hide-junk] [--rename]  drop junk lines / use readable names\n"
        L"  oleviewer deobfuscate <file>             decode hidden commands (strings joined, Chr() folded,\n"
        L"                                         cmd ^ / FOR tricks and PowerShell -e undone); nothing is run\n"
        L"  oleviewer replace-vba <file> <module> <source.bas> [-o out]\n"
        L"                                         write a copy of the document with that macro module\n"
        L"                                         replaced (default out: <file>_edited.<ext>)\n"
        L"  oleviewer extract <file> <path> [-o out] save one node (stream, part, payload, macro)\n"
        L"  oleviewer extract-all <file> [-o dir]    save everything as a folder tree\n"
        L"  oleviewer report  <file> [-o out] [-f pdf|docx|txt|json] [--no-source]\n"
        L"                                         analysis report (findings, IOCs, hashes, flows);\n"
        L"                                         format from -f or the -o extension; no -o = text to stdout\n"
        L"  oleviewer flow    <file> [--ole|--macro] OLE / macro flow as text (default: both)\n"
        L"  oleviewer --install [--no-path]          install for the current user (Start menu, Apps list,\n"
        L"                                         Open with, PATH); no admin rights needed\n"
        L"  oleviewer --uninstall [--quiet]          remove that installation\n\n"
        L"Options:  --color / --no-color   force or disable ANSI syntax coloring\n"
        L"          --accept-disclaimer    accept the usage terms (asked once on first use)\n"
        L"Paths are as printed by 'list'; the root name may be omitted, '\\' or '/' both work.\n");
}

namespace {
ViewHint ParseMode(const std::wstring& m) {
    if (m == L"hex") return VH_HEX; if (m == L"text") return VH_TEXT; if (m == L"xml") return VH_XML;
    if (m == L"vba") return VH_VBA; if (m == L"strings") return VH_STRINGS;
    return VH_AUTO;
}

void PrintNode(const Line& l) { out.Line(l); }

void Dump(const Node& n, ViewHint mode, const VbaView& v = VbaView()) {
    std::unique_ptr<LineSource> src(CreateSource(n, mode, v));
    Line l;
    for (size_t i = 0; i < src->Count(); i++) { src->Get(i, l); PrintNode(l); }
}

std::vector<int> VbaModules(const Document& doc) {
    std::vector<int> m;
    for (size_t i = 0; i < doc.Nodes().size(); i++) if (doc.Nodes()[i].kind == NK_VBA || doc.Nodes()[i].kind == NK_XLM) m.push_back((int)i);
    return m;
}

// Prints the decoded-commands listing with headings and URLs colored.
void PrintDecoded(const std::wstring& text) {
    std::unique_ptr<LineSource> src(CreateDecodedSource(text));
    Line l;
    for (size_t i = 0; i < src->Count(); i++) { src->Get(i, l); PrintNode(l); }
}

bool MakeDirs(const std::wstring& dir) {
    for (size_t i = 3; i <= dir.size(); i++)
        if (i == dir.size() || dir[i] == L'\\' || dir[i] == L'/') CreateDirectoryW(dir.substr(0, i).c_str(), nullptr);
    DWORD a = GetFileAttributesW(dir.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring FullPath(const std::wstring& p) {
    wchar_t b[MAX_PATH * 2];
    DWORD n = GetFullPathNameW(p.c_str(), MAX_PATH * 2, b, nullptr);
    return n && n < MAX_PATH * 2 ? std::wstring(b) : p;
}
} // namespace

// ------------------------------------------------------------------ shared helpers
bool g_cliConsoleBinary = false;

bool WriteBytes(const std::wstring& file, const Bytes& data) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = data.empty() || WriteFile(h, data.data(), (DWORD)data.size(), &w, nullptr);
    CloseHandle(h);
    return ok && w == data.size();
}

std::wstring DefaultExtractName(const Node& n) { return Document::SafeFileName(n.name); }

int ExtractTree(const Document& doc, int id, const std::wstring& dir) {
    const Node& n = doc.Get(id);
    int count = 0;
    std::wstring name = DefaultExtractName(n);
    bool wrote = false;
    if (n.kind != NK_ROOT && n.hasData) {
        if (!MakeDirs(dir)) return 0;
        if (WriteBytes(dir + L"\\" + name, n.data)) { count++; wrote = true; }
    }
    if (!n.children.empty()) {
        std::wstring sub = n.kind == NK_ROOT ? dir : dir + L"\\" + name + (wrote ? L".contents" : L"");
        for (int c : n.children) count += ExtractTree(doc, c, sub);
    }
    return count;
}

bool IsCliCommand(const wchar_t* a) {
    static const wchar_t* cmds[] = { L"list", L"info", L"dump", L"vba", L"extract", L"extract-all", L"help", L"report", L"flow",
                                     L"replace-vba", L"deobfuscate", L"deobf", L"--install", L"--uninstall", L"-h", L"--help", L"/?", L"-?", L"--version", nullptr };
    for (int i = 0; cmds[i]; i++) if (!_wcsicmp(a, cmds[i])) return true;
    return false;
}

// ------------------------------------------------------------------ entry
int RunCli(int argc, wchar_t** argv) {
    if (argc < 2 || !IsCliCommand(argv[1])) return -1;
    std::vector<std::wstring> pos;
    std::wstring outPath, mode, fmt;
    int colorOpt = -1;
    std::vector<std::wstring> flags;
    auto has = [&](const wchar_t* f) { for (auto& x : flags) if (x == f) return true; return false; };
    for (int i = 2; i < argc; i++) {
        std::wstring a = argv[i];
        if ((a == L"-o" || a == L"--out") && i + 1 < argc) outPath = argv[++i];
        else if ((a == L"-m" || a == L"--mode") && i + 1 < argc) mode = argv[++i];
        else if ((a == L"-f" || a == L"--format") && i + 1 < argc) fmt = argv[++i];
        else if (a == L"--color") colorOpt = 1;
        else if (a == L"--no-color") colorOpt = 0;
        else if (a == L"--no-source" || a == L"--ole" || a == L"--macro" || a == L"--explain" || a == L"--quiet" ||
                 a == L"--no-path" || a == L"--accept-disclaimer" ||
                 a == L"--hide-junk" || a == L"--rename") flags.push_back(a);
        else pos.push_back(a);
    }
    std::wstring cmd = argv[1];
    for (auto& c : cmd) c = (wchar_t)towlower(c);
    bool setupCmd = cmd == L"--install" || cmd == L"--uninstall";
    out.Init(colorOpt, !setupCmd);                 // started from Settings > Apps: no console, use message boxes
    int rc = 0;
    bool quiet = has(L"--quiet");

    if (cmd == L"--version") { out.Write(L"OleViewer " OLEVIEW_VERSION L"\n"); out.Flush(); return 0; }
    if (cmd == L"--uninstall") {
        if (!out.Usable() && !quiet &&
            MessageBoxW(nullptr, L"Remove OleViewer from this computer?\n\nThis deletes the program folder, the Start menu shortcut, "
                                 L"the PATH entry and the \"Open with\" registration.", L"Uninstall OleViewer",
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return 1;
        std::wstring log;
        bool ok = UninstallApp(log);
        if (out.Usable()) out.Write(log);
        else if (!quiet) MessageBoxW(nullptr, log.c_str(), L"Uninstall OleViewer", MB_ICONINFORMATION);
        out.Flush();
        return ok ? 0 : 1;
    }
    if (!(cmd == L"help" || ((cmd[0] == L'-' || cmd[0] == L'/') && !setupCmd)) && !Disclaimer(has(L"--accept-disclaimer"))) {
        out.Flush();
        return 4;
    }
    if (cmd == L"--install") {
        std::wstring log;
        bool ok = InstallApp(!has(L"--no-path"), log);
        if (out.Usable()) out.Write(log);
        else if (!quiet) MessageBoxW(nullptr, log.c_str(), L"Install OleViewer", ok ? MB_ICONINFORMATION : MB_ICONERROR);
        out.Flush();
        return ok ? 0 : 1;
    }
    if (cmd == L"help" || cmd[0] == L'-' || cmd[0] == L'/' || pos.empty()) { Usage(); out.Flush(); return cmd == L"help" || cmd[0] == L'-' || cmd[0] == L'/' ? 0 : 2; }

    Document doc;
    std::wstring err;
    if (!doc.Load(FullPath(pos[0]), err)) { Err(err + L": " + pos[0]); out.Flush(); return 1; }

    auto need = [&](int& id) -> bool {
        if (pos.size() < 2) { Err(L"missing <path> argument (see 'oleviewer list')"); return false; }
        id = doc.Find(pos[1]);
        if (id < 0) { Err(L"no such node: " + pos[1]); return false; }
        return true;
    };

    if (cmd == L"list") {
        out.Write(L"Format: " + doc.Get(0).info + L"\n\n");
        out.Write(Fmt(L"%12s  %-8s  %s\n", L"SIZE", L"KIND", L"PATH"));
        std::vector<int> order, stack(doc.Get(0).children.rbegin(), doc.Get(0).children.rend());
        while (!stack.empty()) {                 // depth-first = tree order
            int i = stack.back(); stack.pop_back();
            order.push_back(i);
            stack.insert(stack.end(), doc.Get(i).children.rbegin(), doc.Get(i).children.rend());
        }
        for (int i : order) {
            const Node& n = doc.Get(i);
            Line l;
            std::wstring sz = n.hasData ? std::to_wstring(n.data.size()) : L"-";
            l.text = Fmt(L"%12s  %-8s  ", sz.c_str(), Document::KindName(n.kind).c_str());
            size_t s = l.text.size();
            l.spans.push_back({ 0, 12, C_NUMBER });
            Color kc = n.kind == NK_VBA || n.kind == NK_XLM || n.kind == NK_ASM || n.hot ? C_ALERT : n.kind == NK_PAYLOAD || n.kind == NK_OBJECT ? C_STRING : (n.children.empty() ? C_ATTR : C_TAG);
            l.spans.push_back({ 14, 8, kc });
            l.text += n.path.substr(n.path.find(L'/') + 1);
            l.spans.push_back({ (uint32_t)s, (uint32_t)(l.text.size() - s), n.children.empty() ? C_TEXT : C_KEYWORD });
            std::wstring role = Document::VbaRole(n);
            if (!role.empty()) { size_t r = l.text.size(); l.text += L"  (" + role + L")"; l.spans.push_back({ (uint32_t)r, (uint32_t)(l.text.size() - r), C_COMMENT }); }
            out.Line(l);
        }
    } else if (cmd == L"info") {
        int id; if (!need(id)) rc = 1; else {
            const Node& n = doc.Get(id);
            out.Write(L"Path:     " + n.path + L"\nKind:     " + Document::KindName(n.kind) + L"\n");
            out.Write(L"Size:     " + (n.hasData ? std::to_wstring(n.data.size()) + L" bytes" : std::wstring(L"-")) + L"\n");
            out.Write(L"Children: " + std::to_wstring(n.children.size()) + L"\nDetails:  " + n.info + L"\n");
        }
    } else if (cmd == L"dump") {
        int id; if (!need(id)) rc = 1; else {
            VbaView v;
            Deobf d;
            v.explain = has(L"--explain"); v.hideJunk = has(L"--hide-junk");
            if ((doc.Get(id).kind == NK_VBA || doc.Get(id).kind == NK_XLM) && (v.explain || v.hideJunk || has(L"--rename"))) {
                Deobfuscate(doc, VbaModules(doc), d);
                v.notes = &d.notes[id];
                if (has(L"--rename")) v.rename = &d.rename;
            }
            Dump(doc.Get(id), ParseMode(mode), v);
        }
    } else if (cmd == L"deobfuscate" || cmd == L"deobf") {
        std::vector<int> mods = VbaModules(doc);
        if (mods.empty()) { out.Write(L"No macros found.\n"); rc = 3; }
        else {
            Deobf d;
            Deobfuscate(doc, mods, d);
            std::wstring s = DecodedText(d, doc);
            PrintDecoded(has(L"--rename") ? RenameWords(s, d.rename) : s);
        }
    } else if (cmd == L"vba") {
        int found = 0;
        Deobf d;
        bool rename = has(L"--rename");
        if (has(L"--explain") || has(L"--hide-junk") || rename) Deobfuscate(doc, VbaModules(doc), d);
        for (size_t ni = 0; ni < doc.Nodes().size(); ni++) {
            const Node& n = doc.Nodes()[ni];
            if (n.kind != NK_VBA && n.kind != NK_XLM) continue;
            Line h; h.text = L"' ==== " + n.path + L" ====";
            h.spans.push_back({ 0, (uint32_t)h.text.size(), C_COMMENT });
            out.Line(h);
            VbaView v;
            v.explain = has(L"--explain"); v.hideJunk = has(L"--hide-junk");
            v.notes = &d.notes[(int)ni];
            if (rename) v.rename = &d.rename;
            Dump(n, VH_VBA, v);
            out.Write(L"\n");
            found++;
        }
        if (!found) { out.Write(L"No macros found.\n"); rc = 3; }
    } else if (cmd == L"extract") {
        int id; if (!need(id)) rc = 1; else {
            const Node& n = doc.Get(id);
            if (n.hasData && n.kind != NK_ROOT) {
                std::wstring f = outPath.empty() ? DefaultExtractName(n) : outPath;
                DWORD a = GetFileAttributesW(f.c_str());
                if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) f += L"\\" + DefaultExtractName(n);
                if (WriteBytes(f, n.data)) out.Write(Fmt(L"Saved %zu bytes to %s\n", n.data.size(), FullPath(f).c_str()));
                else { Err(L"cannot write " + f); rc = 1; }
            } else {
                std::wstring d = FullPath(outPath.empty() ? DefaultExtractName(n) : outPath);
                int c = ExtractTree(doc, id, d);
                out.Write(Fmt(L"Extracted %d file(s) to %s\n", c, d.c_str()));
                if (!c) rc = 1;
            }
        }
    } else if (cmd == L"report") {
        Analysis an;
        Analyze(doc, an);
        ReportOptions ro;
        ro.includeSource = !has(L"--no-source");
        ReportFormat rf = RF_TEXT;
        if (!fmt.empty()) {
            std::wstring f = fmt; for (auto& c : f) c = (wchar_t)towlower(c);
            rf = f == L"pdf" ? RF_PDF : f == L"docx" ? RF_DOCX : f == L"json" ? RF_JSON : RF_TEXT;
        } else if (!outPath.empty()) rf = ReportFormatFromPath(outPath);
        if (outPath.empty() && (rf == RF_PDF || rf == RF_DOCX)) {
            std::wstring base = pos[0];
            size_t dot = base.find_last_of(L'.'), sl = base.find_last_of(L"\\/");
            if (dot != std::wstring::npos && (sl == std::wstring::npos || dot > sl)) base.erase(dot);
            outPath = base + L"_report" + (rf == RF_PDF ? L".pdf" : L".docx");
        }
        if (outPath.empty()) {                       // text / json to stdout
            std::wstring tmp;
            wchar_t dir[MAX_PATH], name[MAX_PATH];
            GetTempPathW(MAX_PATH, dir);
            GetTempFileNameW(dir, L"olv", 0, name);
            std::wstring err;
            if (WriteReport(doc, an, name, rf, ro, err)) {
                HANDLE h = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    DWORD sz = GetFileSize(h, nullptr), rd = 0;
                    std::string buf(sz, 0);
                    ReadFile(h, &buf[0], sz, &rd, nullptr);
                    CloseHandle(h);
                    out.Write(Widen(buf, CP_UTF8));
                }
            } else { Err(err); rc = 1; DeleteFileW(name); }
        } else {
            std::wstring err, full = FullPath(outPath);
            if (WriteReport(doc, an, full, rf, ro, err))
                out.Write(L"Report saved: " + full + L"\nVerdict: " + an.verdict + L" (score " + std::to_wstring(an.score) + L"/100), " +
                          std::to_wstring(an.findings.size()) + L" finding(s), " + std::to_wstring(an.iocs.size()) + L" IOC(s)\n");
            else { Err(err); rc = 1; }
        }
    } else if (cmd == L"flow") {
        Analysis an;
        Analyze(doc, an);
        bool ole = !has(L"--macro"), mac = !has(L"--ole");
        if (ole) { Line h; h.text = L"# OLE flow"; h.spans.push_back({ 0, (uint32_t)h.text.size(), C_KEYWORD }); out.Line(h); out.Write(GraphToText(an.oleFlow) + L"\n"); }
        if (mac) { Line h; h.text = L"# Macro flow"; h.spans.push_back({ 0, (uint32_t)h.text.size(), C_KEYWORD }); out.Line(h); out.Write(GraphToText(an.macroFlow)); }
    } else if (cmd == L"replace-vba") {
        int id = pos.size() >= 2 ? doc.Find(pos[1]) : -1;
        if (id < 0 && pos.size() >= 2)                // also accept a bare module name: Module1 or Module1.bas
            for (size_t i = 0; i < doc.Nodes().size(); i++) {
                const Node& n = doc.Get((int)i);
                std::wstring stem = n.name.substr(0, n.name.find_last_of(L'.'));
                if (n.kind == NK_VBA && (!_wcsicmp(n.name.c_str(), pos[1].c_str()) || !_wcsicmp(stem.c_str(), pos[1].c_str()))) { id = (int)i; break; }
            }
        if (pos.size() < 3) { Err(L"usage: oleviewer replace-vba <file> <module> <source.bas> [-o out]"); rc = 2; }
        else if (id < 0 || doc.Get(id).kind != NK_VBA) { Err(L"no such macro module: " + pos[1] + L" (see 'oleviewer list')"); rc = 1; }
        else {
            Document src;
            HANDLE h = CreateFileW(FullPath(pos[2]).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
            Bytes b;
            if (h != INVALID_HANDLE_VALUE) {
                DWORD sz = GetFileSize(h, nullptr), rd = 0;
                if (sz < 0x4000000) { b.resize(sz); ReadFile(h, b.data(), sz, &rd, nullptr); b.resize(rd); }
                CloseHandle(h);
            }
            std::wstring text = DecodeText(b), err;
            if (h == INVALID_HANDLE_VALUE) { Err(L"cannot read " + pos[2]); rc = 1; }
            else if (!doc.SetVbaSource(id, text, err)) { Err(err); rc = 1; }
            else {
                std::wstring o = outPath;
                if (o.empty()) {
                    std::wstring in = FullPath(pos[0]);
                    size_t dot = in.find_last_of(L'.'), sl = in.find_last_of(L'\\');
                    o = (dot != std::wstring::npos && dot > sl) ? in.substr(0, dot) + L"_edited" + in.substr(dot) : in + L"_edited";
                }
                o = FullPath(o);
                if (!doc.Modified()) out.Write(L"The new source is identical to the current one; nothing to save.\n");
                else if (doc.SaveAs(o, err))
                    out.Write(L"Saved " + o + L"\nModule " + doc.Get(id).name + L" replaced; the compiled VBA cache was cleared so Office recompiles from source.\n");
                else { Err(err); rc = 1; }
            }
        }
    } else if (cmd == L"extract-all") {
        std::wstring d = outPath;
        if (d.empty()) {
            d = pos[0];
            size_t dot = d.find_last_of(L'.'), sl = d.find_last_of(L"\\/");
            if (dot != std::wstring::npos && (sl == std::wstring::npos || dot > sl)) d.erase(dot);
            d += L"_extracted";
        }
        d = FullPath(d);
        int c = ExtractTree(doc, 0, d);
        out.Write(Fmt(L"Extracted %d file(s) to %s\n", c, d.c_str()));
        if (!c) rc = 1;
    }
    out.Flush();
    return rc;
}
