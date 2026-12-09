// gui.cpp - main window: tree of OLE nodes, colored viewer, find bar, extraction
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <uxtheme.h>
#include "codeview.h"
#include "cli.h"
#include "resource.h"
#include "settings.h"
#include "analysis.h"
#include "report.h"
#include "graphview.h"
#include "setup.h"
#include <memory>

enum {
    ID_TREE = 100, ID_VIEW, ID_STATUS, ID_FINDEDIT, ID_FINDLABEL,
    IDM_OPEN = 200, IDM_RELOAD, IDM_EXTRACT, IDM_EXTRACT_TREE, IDM_EXTRACT_ALL, IDM_EXIT,
    IDM_COPY, IDM_SELALL, IDM_FIND, IDM_FINDNEXT, IDM_FINDPREV, IDM_COPYPATH,
    IDM_MODE_AUTO, IDM_MODE_HEX, IDM_MODE_TEXT, IDM_MODE_XML, IDM_MODE_VBA, IDM_MODE_STRINGS,
    IDM_ZOOMIN, IDM_ZOOMOUT, IDM_ZOOMRESET, IDM_ABOUT, IDM_NEXTVBA, IDM_CLOSE, IDM_SETTINGS,
    IDM_FLOW_OLE, IDM_FLOW_MACRO, IDM_REPORT, IDM_SAVEPNG, IDM_FIT,
    IDM_ESCAPE, IDM_EXPLAIN, IDM_EDITMACRO, IDM_EDIT_APPLY, IDM_EDIT_CANCEL, IDM_SAVEDOC, IDM_DISCLAIMER, ID_MACROEDIT,
    IDM_COPYLINE, IDM_COPYALL, IDM_FINDSEL, IDM_HIDEJUNK, IDM_READABLE, IDM_DECODED, IDM_GOTODEF, IDM_WRAP, IDM_TREE_EXPAND, IDM_TREE_COLLAPSE, IDM_VIEW_CODE
};

static HINSTANCE g_hi;
static HWND g_main, g_tree, g_view, g_status, g_find, g_findLabel;
static HFONT g_uiFont;
static HIMAGELIST g_images;
static HWND g_graph;
static Analysis g_an;
static int g_flow = 0;                // 0 = content view, 1 = OLE flow, 2 = macro flow
static HWND g_edit, g_editInfo, g_editApply, g_editCancel;   // macro editor (shown instead of the viewer)
static HFONT g_editFont;
static HBRUSH g_editBrush;
static WNDPROC g_editOrigProc;
#define WM_APP_TREELEFT (WM_APP + 9)
static void ShowWelcome(int page = 0);
static void BuildStartTree();
static int NodeImage(const Node& n);
static int g_editing = -1;            // node being edited, -1 = not editing
static Document g_doc;
static bool g_loaded = false;
static ViewHint g_mode = VH_AUTO;
static int g_split = 300, g_findH = 26, g_tbH = 0;
static HWND g_toolbar;
static bool g_splitting = false;
static WNDPROC g_findOrigProc;

static const LPARAM kDecodedItem = 0x7FFFFFF0;     // tree item "Decoded commands" (not a document node)
static HTREEITEM g_decodedItem;
// start page items (shown in the tree while no document is open); lParam values are negative
static const LPARAM kStartOpen = -10, kStartTips = -20, kStartFiles = -21, kStartRecent0 = -100;   // recent file i = kStartRecent0 - i

static LPARAM SelectedParam() {
    HTREEITEM it = TreeView_GetSelection(g_tree);
    if (!it) return -1;
    TVITEMW tv = { TVIF_PARAM }; tv.hItem = it;
    TreeView_GetItem(g_tree, &tv);
    return tv.lParam;
}
static int Selected() { LPARAM p = SelectedParam(); return p == kDecodedItem ? -1 : (int)p; }
static bool DecodedSelected() { return g_loaded && SelectedParam() == kDecodedItem; }

static void SetStatus(int part, const std::wstring& s) { SendMessageW(g_status, SB_SETTEXTW, part, (LPARAM)s.c_str()); }

static std::wstring SizeStr(size_t n) {
    wchar_t b[64];
    if (n < 1024) wsprintfW(b, L"%u bytes", (unsigned)n);
    else swprintf(b, 64, L"%.1f KB (%Iu bytes)", n / 1024.0, n);
    return b;
}

static const wchar_t* ModeName(ViewHint m) {
    static const wchar_t* n[] = { L"Auto", L"Hex", L"Text", L"XML", L"VBA", L"Strings" };
    return n[m];
}

static void CheckMode();
static void Layout();

static const Graph* FlowGraph() { return g_flow == 1 ? &g_an.oleFlow : g_flow == 2 ? &g_an.macroFlow : nullptr; }

static void FlowStatus() {
    const Graph* g = FlowGraph();
    if (!g) return;
    SetStatus(0, g_loaded ? L"Verdict: " + g_an.verdict + L" (risk " + std::to_wstring(g_an.score) + L"/100), " +
                            std::to_wstring(g_an.findings.size()) + L" finding(s), " + std::to_wstring(g_an.iocs.size()) + L" IOC(s)" : L"");
    SetStatus(1, std::to_wstring(g->nodes.size()) + L" nodes");
    SetStatus(2, g_flow == 1 ? L"View: OLE flow" : L"View: Macro flow");
}

static void ShowFlow(int which) {
    g_flow = which;
    GraphView_SetGraph(g_graph, g_loaded ? FlowGraph() : nullptr);
    ShowWindow(g_view, SW_HIDE); ShowWindow(g_find, SW_HIDE); ShowWindow(g_findLabel, SW_HIDE);
    ShowWindow(g_graph, SW_SHOW);
    Layout();
    GraphView_Fit(g_graph);
    SetFocus(g_graph);
    CheckMode();
    FlowStatus();
}

static void ExitFlow() {
    if (!g_flow) return;
    g_flow = 0;
    ShowWindow(g_graph, SW_HIDE);
    ShowWindow(g_view, SW_SHOW); ShowWindow(g_find, SW_SHOW); ShowWindow(g_findLabel, SW_SHOW);
    Layout();
    CheckMode();
}

static HTREEITEM FindTreeItem(int id) {
    std::vector<HTREEITEM> stack{ TreeView_GetRoot(g_tree) };
    while (!stack.empty()) {
        HTREEITEM it = stack.back(); stack.pop_back();
        for (; it; it = TreeView_GetNextSibling(g_tree, it)) {
            TVITEMW tv = { TVIF_PARAM }; tv.hItem = it; TreeView_GetItem(g_tree, &tv);
            if ((int)tv.lParam == id) return it;
            if (HTREEITEM c = TreeView_GetChild(g_tree, it)) stack.push_back(c);
        }
    }
    return nullptr;
}

// Items that are an RTF inside an Office file, or hold a URL / suspicious code: bold (the tree measures the width itself) - the red comes from custom draw.
static bool Highlighted(int id) {
    return id >= 0 && id < (int)g_doc.Nodes().size() && (g_doc.Get(id).hot || (g_loaded && g_an.suspicious.count(id)));
}

static void ApplyHighlight() {
    std::vector<HTREEITEM> stack{ TreeView_GetRoot(g_tree) };
    while (!stack.empty()) {
        HTREEITEM it = stack.back(); stack.pop_back();
        for (; it; it = TreeView_GetNextSibling(g_tree, it)) {
            TVITEMW tv = { TVIF_PARAM }; tv.hItem = it; TreeView_GetItem(g_tree, &tv);
            if (tv.lParam != kDecodedItem) {
                TVITEMW s = { TVIF_STATE }; s.hItem = it; s.stateMask = TVIS_BOLD; s.state = Highlighted((int)tv.lParam) ? TVIS_BOLD : 0;
                TreeView_SetItem(g_tree, &s);
            }
            if (HTREEITEM c = TreeView_GetChild(g_tree, it)) stack.push_back(c);
        }
    }
    InvalidateRect(g_tree, nullptr, FALSE);
}

static void SelectNode(int id) {
    if (HTREEITEM it = FindTreeItem(id)) { TreeView_SelectItem(g_tree, it); TreeView_EnsureVisible(g_tree, it); }
}

static void ShowNode() {
    if (DecodedSelected()) {
        std::wstring s = DecodedText(g_an.deobf, g_doc);
        if (g_set.readableNames) s = RenameWords(s, g_an.deobf.rename);
        CodeView_SetSource(g_view, CreateDecodedSource(s), false);
        SetStatus(0, std::to_wstring(g_an.deobf.chains.size()) + L" hidden command(s) decoded without running anything");
        SetStatus(1, L"");
        SetStatus(2, L"View: Decoded commands");
        return;
    }
    int id = Selected();
    if (!g_loaded) {
        LPARAM p = SelectedParam();
        if (p == kStartTips) ShowWelcome(1);
        else if (p == kStartFiles) ShowWelcome(2);
        else if (p <= kStartRecent0) {
            size_t i = (size_t)(kStartRecent0 - p);
            ShowWelcome(0);
            if (i < g_set.recent.size()) SetStatus(0, g_set.recent[i] + L"  (double-click to open, Delete to remove from the list)");
        } else ShowWelcome(0);
        return;
    }
    if (id < 0) { CodeView_SetSource(g_view, nullptr, false); return; }
    const Node& n = g_doc.Get(id);
    ViewHint m = g_mode == VH_AUTO ? Document::Detect(n) : g_mode;
    if (!n.hasData && n.children.size()) {
        // Storage / folder: show a listing of its children instead of empty content.
        std::wstring s = n.info + L"\n\n";
        for (int c : n.children) {
            const Node& k = g_doc.Get(c);
            wchar_t b[64]; swprintf(b, 64, L"%-9s %12s  ", Document::KindName(k.kind).c_str(), k.hasData ? std::to_wstring(k.data.size()).c_str() : L"-");
            s += b + k.name + L"\n";
        }
        Node tmp; tmp.data.assign((const uint8_t*)s.c_str(), (const uint8_t*)(s.c_str() + s.size()));
        tmp.hasData = true;
        // UTF-16 text with BOM so DecodeText picks it up exactly
        tmp.data.insert(tmp.data.begin(), { 0xFF, 0xFE });
        static Node holder; holder = tmp;          // HexSource/TextSource may reference node data
        CodeView_SetSource(g_view, CreateSource(holder, VH_TEXT), false);
        m = VH_TEXT;
    } else {
        VbaView v;
        v.explain = g_set.explainVba;
        v.hideJunk = g_set.hideJunk;
        auto nf = g_an.deobf.notes.find(id);
        if (nf != g_an.deobf.notes.end()) v.notes = &nf->second;
        if (g_set.readableNames && n.kind == NK_VBA) v.rename = &g_an.deobf.rename;
        CodeView_SetSource(g_view, CreateSource(n, m, v), m != VH_HEX);
    }
    SetStatus(0, n.info);
    SetStatus(1, n.hasData ? SizeStr(n.data.size()) : L"");
    SetStatus(2, std::wstring(L"View: ") + ModeName(m) + (g_mode == VH_AUTO ? L" (auto)" : L""));
}

// ------------------------------------------------------------------ macro editing
static void OpenFile(const std::wstring& f, bool confirm = true);
static void AddDecodedItem();

static void ShowWelcome(int page) {
    static const wchar_t* kHome =
        L"== OleViewer " OLEVIEW_VERSION L"\n"
        L"Static viewer and analyzer for Office / OLE / RTF / OOXML files. Nothing you open is ever executed.\n"
        L"\n"
        L"== Getting started\n"
        L"  - Drag a file onto this window, or double-click \"Open a file...\" (Ctrl+O) in the tree.\n"
        L"  - Double-click a recent file in the tree to open it again.\n"
        L"  - Select an item in the tree to see its code. Items with a URL or suspicious code are red and bold.\n"
        L"  - The status bar on the right shows the verdict once a file is loaded.\n"
        L"\n"
        L"Open \"Tips and shortcuts\" or \"Supported files\" under Help in the tree for more.\n";
    static const wchar_t* kTips =
        L"== Tips and shortcuts\n"
        L"  - Ctrl+7 / Ctrl+8: OLE flow and macro flow diagrams. Click a box to jump to its code.\n"
        L"  - Ctrl+9: Decoded commands - obfuscated strings and scripts decoded without running them.\n"
        L"  - Ctrl+M: explain macro lines; Ctrl+J: hide junk lines; Ctrl+N: readable names.\n"
        L"  - Ctrl+1 .. Ctrl+6: switch between hex, text, XML, VBA and strings views.\n"
        L"  - Ctrl+F: find; F3 / Shift+F3: next / previous; F8: next macro module.\n"
        L"  - Ctrl+S: extract the selected item; Ctrl+E: extract everything; Ctrl+R: export a report.\n"
        L"  - F2: edit a macro in memory; F12: save the document with the edited macros.\n"
        L"  - Ctrl++ / Ctrl+- / Ctrl+0: zoom.\n"
        L"  - Ctrl+L: wrap long lines. Right-click the tree for Expand all / Collapse all.\n"
        L"  - Esc: exit the program (it asks first).\n"
        L"\n"
        L"== Colors in the tree\n"
        L"  - Red and bold: the item holds a URL or suspicious code.\n"
        L"  - Red: macro code.  Orange: embedded object or file.  Blue: folder / storage.\n"
        L"\n"
        L"== Command line\n"
        L"  oleviewer.com report|list|info|dump|vba|extract|flow|deobfuscate <file>\n";
    static const wchar_t* kFiles =
        L"== Supported files\n"
        L"  - Old Office files: .doc, .xls, .ppt (and their templates)\n"
        L"  - New Office files: .docx, .docm, .xlsx, .xlsm, .pptx, .pptm (and their templates)\n"
        L"  - .rtf files with embedded objects\n"
        L"  - Outlook .msg files\n"
        L"  - Raw vbaProject.bin and other OLE (compound) files\n"
        L"\n"
        L"The file type is detected from the content, so a wrong extension (for example an RTF or\n"
        L"a ZIP renamed to .doc) is handled correctly.\n";
    CodeView_SetSource(g_view, CreateDecodedSource(page == 1 ? kTips : page == 2 ? kFiles : kHome), false);
    SetStatus(2, L"");
}

static void BuildStartTree() {
    g_decodedItem = nullptr;
    SendMessageW(g_tree, WM_SETREDRAW, FALSE, 0);
    TreeView_DeleteAllItems(g_tree);
    Node folder, file;
    folder.kind = NK_STORAGE; file.kind = NK_ROOT;
    auto add = [&](HTREEITEM parent, const std::wstring& text, LPARAM param, int img) {
        TVINSERTSTRUCTW is = {};
        is.hParent = parent; is.hInsertAfter = TVI_LAST;
        is.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_IMAGE | TVIF_SELECTEDIMAGE;
        is.item.iImage = is.item.iSelectedImage = img;
        is.item.pszText = (LPWSTR)text.c_str();
        is.item.lParam = param;
        return TreeView_InsertItem(g_tree, &is);
    };
    HTREEITEM first = add(TVI_ROOT, L"Open a file...  (Ctrl+O, or drop a file here)", kStartOpen, NodeImage(file));
    HTREEITEM rec = add(TVI_ROOT, L"Recent files", -1, NodeImage(folder));
    if (g_set.recent.empty()) add(rec, L"(none yet)", -1, NodeImage(Node()));
    for (size_t i = 0; i < g_set.recent.size(); i++) {
        const std::wstring& p = g_set.recent[i];
        size_t sl = p.find_last_of(L"\\/");
        std::wstring name = sl == std::wstring::npos ? p : p.substr(sl + 1);
        if (name.size() > 36) name = name.substr(0, 16) + L"..." + name.substr(name.size() - 17);
        add(rec, name, kStartRecent0 - (LPARAM)i, NodeImage(file));
    }
    HTREEITEM help = add(TVI_ROOT, L"Help", -1, NodeImage(folder));
    add(help, L"Tips and shortcuts", kStartTips, NodeImage(Node()));
    add(help, L"Supported files", kStartFiles, NodeImage(Node()));
    TreeView_Expand(g_tree, rec, TVE_EXPAND);
    TreeView_Expand(g_tree, help, TVE_EXPAND);
    SendMessageW(g_tree, WM_SETREDRAW, TRUE, 0);
    TreeView_SelectItem(g_tree, first);
    PostMessageW(g_main, WM_APP_TREELEFT, 0, 0);
}

static void AddRecent(const std::wstring& f) {
    wchar_t full[MAX_PATH * 2];
    DWORD n = GetFullPathNameW(f.c_str(), MAX_PATH * 2, full, nullptr);
    std::wstring p = n && n < MAX_PATH * 2 ? std::wstring(full) : f;
    auto& r = g_set.recent;
    for (size_t i = 0; i < r.size();) if (!_wcsicmp(r[i].c_str(), p.c_str())) r.erase(r.begin() + i); else i++;
    r.insert(r.begin(), p);
    if (r.size() > 10) r.resize(10);
    g_set.Save();
}

// Double-click / Enter on a start-page item.
static void ActivateStartItem() {
    LPARAM p = SelectedParam();
    if (p == kStartOpen) { PostMessageW(g_main, WM_COMMAND, IDM_OPEN, 0); return; }
    if (p <= kStartRecent0) {
        size_t i = (size_t)(kStartRecent0 - p);
        if (i >= g_set.recent.size()) return;
        std::wstring f = g_set.recent[i];
        if (GetFileAttributesW(f.c_str()) == INVALID_FILE_ATTRIBUTES) {
            g_set.recent.erase(g_set.recent.begin() + i);
            g_set.Save();
            BuildStartTree();
            SetStatus(0, L"File not found, removed from the list: " + f);
            return;
        }
        OpenFile(f);
    }
}

static void RemoveStartRecent() {
    LPARAM p = SelectedParam();
    if (p > kStartRecent0) return;
    size_t i = (size_t)(kStartRecent0 - p);
    if (i >= g_set.recent.size()) return;
    g_set.recent.erase(g_set.recent.begin() + i);
    g_set.Save();
    BuildStartTree();
}

static void UpdateTitle() {
    std::wstring t = g_loaded ? L"OleViewer " OLEVIEW_VERSION L" - " + g_doc.FileName() + (g_doc.Modified() ? L"  *" : L"") : L"OleViewer " OLEVIEW_VERSION;
    SetWindowTextW(g_main, t.c_str());
}

static std::wstring Crlf(const std::wstring& s) {
    std::wstring r;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == L'\r') { if (i + 1 < s.size() && s[i + 1] == L'\n') i++; r += L"\r\n"; }
        else if (s[i] == L'\n') r += L"\r\n";
        else r += s[i];
    }
    return r;
}

static void EndEditUi() {
    g_editing = -1;
    for (HWND c : { g_edit, g_editInfo, g_editApply, g_editCancel }) ShowWindow(c, SW_HIDE);
    for (HWND c : { g_view, g_find, g_findLabel }) ShowWindow(c, SW_SHOW);
    Layout();
}

static void EnterEdit() {
    int id = Selected();
    if (!g_loaded || id < 0 || g_doc.Get(id).kind != NK_VBA) {
        MessageBeep(MB_ICONASTERISK);
        SetStatus(0, L"Select a VBA macro module (red gear icon) to edit it");
        return;
    }
    ExitFlow();
    g_editing = id;
    HDC dc = GetDC(g_main);
    int px = -MulDiv(g_set.fontPt, GetDeviceCaps(dc, LOGPIXELSY), 72);
    ReleaseDC(g_main, dc);
    if (g_editFont) DeleteObject(g_editFont);
    g_editFont = CreateFontW(px, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_editFont, 0);
    SetWindowTextW(g_edit, Crlf(g_doc.Get(id).text).c_str());
    SendMessageW(g_edit, EM_SETMODIFY, FALSE, 0);
    SendMessageW(g_edit, EM_SETSEL, 0, 0);
    SetWindowTextW(g_editInfo, (L"Editing " + g_doc.Get(id).name + L"    F2 or Ctrl+Enter = apply,  Esc = cancel").c_str());
    for (HWND c : { g_view, g_find, g_findLabel }) ShowWindow(c, SW_HIDE);
    for (HWND c : { g_edit, g_editInfo, g_editApply, g_editCancel }) ShowWindow(c, SW_SHOW);
    Layout();
    SetFocus(g_edit);
    SetStatus(0, L"Editing macro source. Apply, then use File > Save document as... (F12) to write a new file.");
}

static bool ApplyEdit() {
    if (g_editing < 0) return true;
    int id = g_editing;
    int len = GetWindowTextLengthW(g_edit);
    std::wstring text(len, L'\0');
    if (len) GetWindowTextW(g_edit, &text[0], len + 1);
    std::wstring err;
    if (!g_doc.SetVbaSource(id, text, err)) { MessageBoxW(g_main, err.c_str(), L"Edit macro", MB_ICONERROR); SetFocus(g_edit); return false; }
    EndEditUi();
    if (g_doc.Get(id).modified) {
        if (HTREEITEM it = FindTreeItem(id)) {
            std::wstring role = Document::VbaRole(g_doc.Get(id));
            std::wstring label = g_doc.Get(id).name + (role.empty() ? L"" : L"  (" + role + L")") + L"  *";
            TVITEMW tv = { TVIF_TEXT }; tv.hItem = it; tv.pszText = &label[0];
            TreeView_SetItem(g_tree, &tv);
        }
        Analyze(g_doc, g_an);
        AddDecodedItem();
        ApplyHighlight();
        UpdateTitle();
        SetStatus(0, L"Macro changed in memory. File > Save document as... (F12) writes a new document.");
    }
    ShowNode();
    SetFocus(g_view);
    return true;
}

static void CancelEdit() {
    if (g_editing < 0) return;
    if (SendMessageW(g_edit, EM_GETMODIFY, 0, 0) &&
        MessageBoxW(g_main, (L"Discard your changes to " + g_doc.Get(g_editing).name + L"?").c_str(), L"Edit macro",
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) { SetFocus(g_edit); return; }
    EndEditUi();
    ShowNode();
    SetFocus(g_view);
}

// Leaves the editor before another action. Returns false when the user wants to keep editing.
static bool LeaveEdit() {
    if (g_editing < 0) return true;
    if (!SendMessageW(g_edit, EM_GETMODIFY, 0, 0)) { EndEditUi(); return true; }
    int r = MessageBoxW(g_main, (L"Apply your changes to " + g_doc.Get(g_editing).name + L"?").c_str(), L"Edit macro", MB_YESNOCANCEL | MB_ICONQUESTION);
    if (r == IDCANCEL) { SetFocus(g_edit); return false; }
    if (r == IDYES) return ApplyEdit();
    EndEditUi();
    return true;
}

static bool CmdSaveDoc() {
    if (!g_loaded) return false;
    if (!ApplyEdit()) return false;
    if (!g_doc.Modified()) {
        MessageBoxW(g_main, L"There are no macro changes to save.\n\nSelect a macro module and press F2 to edit it.", L"Save document", MB_ICONINFORMATION);
        return false;
    }
    std::wstring in = g_doc.FileName(), dir = in.substr(0, in.find_last_of(L'\\')), name = g_doc.Get(0).name, ext;
    size_t dot = name.find_last_of(L'.');
    if (dot != std::wstring::npos) { ext = name.substr(dot); name.erase(dot); }
    wchar_t file[MAX_PATH * 4];
    lstrcpynW(file, (name + L"_edited" + ext).c_str(), MAX_PATH * 4);
    std::wstring filter = (ext.empty() ? std::wstring(L"Same format") : L"Same format (*" + ext + L")") + L'\0' +
                          (ext.empty() ? L"*.*" : L"*" + ext) + L'\0' + L"All files (*.*)" + L'\0' + L"*.*" + L'\0' + L'\0';
    OPENFILENAMEW of = { sizeof(of) };
    of.hwndOwner = g_main;
    of.lpstrFilter = filter.c_str();
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.lpstrInitialDir = dir.c_str();
    of.lpstrTitle = L"Save document with edited macros";
    of.lpstrDefExt = ext.empty() ? nullptr : ext.c_str() + 1;
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetSaveFileNameW(&of)) return false;
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    std::wstring err;
    if (!g_doc.SaveAs(file, err)) { MessageBoxW(g_main, err.c_str(), L"Save document", MB_ICONERROR); return false; }
    std::wstring saved = file;
    OpenFile(saved, false);                          // continue with the saved copy, like Office's Save As
    SetStatus(0, L"Saved " + saved + L" - edited modules are stored as source; Office recompiles them on open.");
    return true;
}

// Before discarding the document: offer to save edited macros. False = cancel the action.
static bool ConfirmUnsaved() {
    if (!LeaveEdit()) return false;
    if (!g_loaded || !g_doc.Modified()) return true;
    int r = MessageBoxW(g_main, L"Macros in this document were changed but not saved.\n\nSave a copy with your changes first?",
                        L"OleViewer", MB_YESNOCANCEL | MB_ICONWARNING);
    if (r == IDCANCEL) return false;
    if (r == IDYES) return CmdSaveDoc();
    return true;
}

static LRESULT CALLBACK MacroEditProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_KEYDOWN) {
        bool ctrl = GetKeyState(VK_CONTROL) < 0;
        if (w == VK_ESCAPE) { CancelEdit(); return 0; }
        if (w == VK_F2 || (w == VK_RETURN && ctrl)) { ApplyEdit(); return 0; }
        if (w == VK_F12) { PostMessageW(g_main, WM_COMMAND, IDM_SAVEDOC, 0); return 0; }
        if (ctrl && w == 'A') { SendMessageW(h, EM_SETSEL, 0, -1); return 0; }
    }
    if (m == WM_CHAR && (w == 1 /*Ctrl+A*/ || w == 27 /*Esc*/ || (w == 10 /*Ctrl+Enter*/))) return 0;
    return CallWindowProcW(g_editOrigProc, h, m, w, l);
}

// ------------------------------------------------------------------ disclaimer
static INT_PTR CALLBACK DisclaimerProc(HWND d, UINT m, WPARAM w, LPARAM l) {
    static HFONT head;
    static HBRUSH white;
    switch (m) {
    case WM_INITDIALOG: {
        bool firstRun = l != 0;
        if (!white) white = CreateSolidBrush(RGB(255, 255, 255));
        if (!head) {
            LOGFONTW lf; GetObjectW((HFONT)SendMessageW(d, WM_GETFONT, 0, 0), sizeof(lf), &lf);
            lf.lfHeight = lf.lfHeight * 3 / 2; lf.lfWeight = FW_SEMIBOLD;
            head = CreateFontIndirectW(&lf);
        }
        SendDlgItemMessageW(d, IDC_DISC_HEAD, WM_SETFONT, (WPARAM)head, 0);
        SetDlgItemTextW(d, IDC_DISC_HEAD, L"Please read before using OleViewer");
        SendDlgItemMessageW(d, IDC_DISC_ICON, STM_SETICON, (WPARAM)LoadIcon(nullptr, IDI_WARNING), 0);
        SetDlgItemTextW(d, IDC_DISC_TEXT, DisclaimerText());
        if (firstRun) SetDlgItemTextW(d, IDC_DISC_NOTE, L"Choose \"I agree\" to continue. You are asked only once.");
        else {
            ShowWindow(GetDlgItem(d, IDCANCEL), SW_HIDE);
            SetDlgItemTextW(d, IDOK, L"Close");
            RECT r; GetWindowRect(GetDlgItem(d, IDCANCEL), &r);
            MapWindowPoints(nullptr, d, (POINT*)&r, 2);
            SetWindowPos(GetDlgItem(d, IDOK), nullptr, r.left, r.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
            SetDlgItemTextW(d, IDC_DISC_NOTE, DisclaimerAccepted() ? L"You accepted these terms." : L"");
        }
        ApplyWindowAnimation(d);
        SetFocus(GetDlgItem(d, IDOK));
        return FALSE;
    }
    case WM_CTLCOLORDLG: return (INT_PTR)white;
    case WM_CTLCOLORSTATIC: SetBkMode((HDC)w, TRANSPARENT); SetBkColor((HDC)w, RGB(255, 255, 255)); return (INT_PTR)white;
    case WM_NCHITTEST: if (DialogDragHitTest(d, m, l)) return TRUE; break;
    case WM_COMMAND:
        if (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL) { EndDialog(d, LOWORD(w)); return TRUE; }
        break;
    }
    return FALSE;
}

// ------------------------------------------------------------------ tree icons
enum { IMG_ROOT, IMG_STORAGE, IMG_ZIPFOLDER, IMG_STREAM, IMG_PART, IMG_NESTED, IMG_PAYLOAD, IMG_VBA, IMG_OBJECT, IMG_COUNT };

static void CreateImageList() {
    static const int ids[IMG_COUNT] = { IDI_APP, IDI_NODE_STORAGE, IDI_NODE_ZIPFOLDER, IDI_NODE_STREAM, IDI_NODE_PART,
                                        IDI_NODE_NESTED, IDI_NODE_PAYLOAD, IDI_NODE_VBA, IDI_NODE_OBJECT };
    int cx = GetSystemMetrics(SM_CXSMICON);          // scales with the system DPI
    g_images = ImageList_Create(cx, cx, ILC_COLOR32, IMG_COUNT, 0);
    for (int id : ids) {
        HICON ic = nullptr;
        if (FAILED(LoadIconWithScaleDown(g_hi, MAKEINTRESOURCEW(id), cx, cx, &ic)) || !ic)
            ic = (HICON)LoadImageW(g_hi, MAKEINTRESOURCEW(id), IMAGE_ICON, cx, cx, 0);
        ImageList_AddIcon(g_images, ic);
        DestroyIcon(ic);
    }
    TreeView_SetImageList(g_tree, g_images, TVSIL_NORMAL);
}

static bool EndsWithI(const std::wstring& s, const wchar_t* suf) {
    size_t n = wcslen(suf);
    return s.size() >= n && !_wcsicmp(s.c_str() + s.size() - n, suf);
}

static int NodeImage(const Node& n) {
    switch (n.kind) {
    case NK_ROOT: return IMG_ROOT;
    case NK_STORAGE: return IMG_STORAGE;
    case NK_FOLDER: return IMG_ZIPFOLDER;
    case NK_PAYLOAD: return n.children.empty() ? IMG_PAYLOAD : IMG_NESTED;
    case NK_VARS: return IMG_PAYLOAD;
    case NK_VBA: case NK_XLM: case NK_ASM: return IMG_VBA;
    case NK_OBJECT: return IMG_OBJECT;
    case NK_PART:
        if (!n.children.empty()) return IMG_NESTED;
        return EndsWithI(n.name, L".xml") || EndsWithI(n.name, L".rels") || EndsWithI(n.name, L".vml") ? IMG_PART : IMG_STREAM;
    default: return n.children.empty() ? IMG_STREAM : IMG_NESTED;
    }
}

// Tree: stays scrolled to the far left, unless the user scrolls it sideways by hand.
static bool g_treeUserScroll = false, g_treeSelfScroll = false;
static void TreeToLeft() {
    if (g_treeUserScroll || !g_tree) return;
    g_treeSelfScroll = true;
    SendMessageW(g_tree, WM_HSCROLL, SB_LEFT, 0);
    g_treeSelfScroll = false;
}
static LRESULT CALLBACK TreeSubProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    if ((m == WM_HSCROLL && !g_treeSelfScroll) || m == WM_MOUSEHWHEEL || (m == WM_MOUSEWHEEL && (GET_KEYSTATE_WPARAM(w) & MK_SHIFT)))
        g_treeUserScroll = true;
    if (m == WM_HSCROLL && g_treeSelfScroll == false && LOWORD(w) == SB_LEFT) g_treeUserScroll = false;   // user dragged back to the far left
    return DefSubclassProc(h, m, w, l);
}

static void BuildTree() {
    g_treeUserScroll = false;
    g_decodedItem = nullptr;
    SendMessageW(g_tree, WM_SETREDRAW, FALSE, 0);
    TreeView_DeleteAllItems(g_tree);
    std::vector<HTREEITEM> items(g_doc.Nodes().size());
    for (size_t i = 0; i < g_doc.Nodes().size(); i++) {
        const Node& n = g_doc.Get((int)i);
        TVINSERTSTRUCTW is = {};
        is.hParent = n.parent >= 0 ? items[n.parent] : TVI_ROOT;
        is.hInsertAfter = TVI_LAST;
        is.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_IMAGE | TVIF_SELECTEDIMAGE;
        is.item.iImage = is.item.iSelectedImage = NodeImage(n);
        std::wstring role = Document::VbaRole(n), label = role.empty() ? n.name : n.name + L"  (" + role + L")";
        is.item.pszText = (LPWSTR)label.c_str();
        is.item.lParam = (LPARAM)i;
        items[i] = TreeView_InsertItem(g_tree, &is);
    }
    if (g_set.autoExpand) {
        // Expand everything except big OOXML folders deeper than 2 levels.
        for (size_t i = 0; i < items.size(); i++) {
            int depth = 0;
            for (int p = g_doc.Get((int)i).parent; p >= 0; p = g_doc.Get(p).parent) depth++;
            if (depth < 3 || g_doc.Get((int)i).kind == NK_STORAGE) TreeView_Expand(g_tree, items[i], TVE_EXPAND);
        }
    } else if (!items.empty()) TreeView_Expand(g_tree, items[0], TVE_EXPAND);
    SendMessageW(g_tree, WM_SETREDRAW, TRUE, 0);
    // Select the first VBA module if present (most interesting), else root.
    HTREEITEM sel = items.empty() ? nullptr : items[0];
    for (size_t i = 0; i < items.size(); i++) if (g_doc.Get((int)i).kind == NK_VBA || g_doc.Get((int)i).kind == NK_XLM || g_doc.Get((int)i).kind == NK_ASM) { sel = items[i]; break; }
    if (sel) { TreeView_SelectItem(g_tree, sel); TreeView_EnsureVisible(g_tree, sel); }
}

// "Decoded commands" item at the top of the tree when the macros hide commands.
static void AddDecodedItem() {
    if (g_decodedItem) { TreeView_DeleteItem(g_tree, g_decodedItem); g_decodedItem = nullptr; }
    const Deobf& d = g_an.deobf;
    HTREEITEM root = TreeView_GetRoot(g_tree);
    if (!root || (d.chains.empty() && d.strings.empty())) return;
    std::wstring label = d.chains.empty() ? L"Decoded strings (" + std::to_wstring(d.strings.size()) + L")"
                                          : L"Decoded commands (" + std::to_wstring(d.chains.size()) + L")";
    TVINSERTSTRUCTW is = {};
    is.hParent = root;
    is.hInsertAfter = TVI_FIRST;
    is.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_IMAGE | TVIF_SELECTEDIMAGE;
    is.item.iImage = is.item.iSelectedImage = IMG_PAYLOAD;
    is.item.pszText = &label[0];
    is.item.lParam = kDecodedItem;
    g_decodedItem = TreeView_InsertItem(g_tree, &is);
}

static void OpenFile(const std::wstring& f, bool confirm) {
    if (confirm && !ConfirmUnsaved()) return;
    if (g_editing >= 0) EndEditUi();
    Document d;
    std::wstring err;
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    bool ok = d.Load(f, err);
    if (!ok) { MessageBoxW(g_main, (err + L"\n\n" + f).c_str(), L"OleViewer", MB_ICONERROR); return; }
    CodeView_SetSource(g_view, nullptr, false);       // drop references into the old document first
    g_doc = std::move(d);
    g_loaded = true;
    AddRecent(f);
    g_an = Analysis();
    BuildTree();
    PostMessageW(g_main, WM_APP_TREELEFT, 0, 0);
    UpdateTitle();
    if (!err.empty()) SetStatus(0, err);
    int vba = 0, obj = 0;
    for (auto& n : g_doc.Nodes()) { if (n.kind == NK_VBA || n.kind == NK_XLM) vba++; if (n.kind == NK_PAYLOAD || n.kind == NK_OBJECT) obj++; }
    wchar_t b[128];
    Analyze(g_doc, g_an);
    AddDecodedItem();
    ApplyHighlight();                                 // items with URLs / suspicious code are drawn red and bold
    if (!g_flow) ShowNode();                          // again, now with the de-obfuscator's notes
    swprintf(b, 128, L"%Iu nodes, %d macro(s), %d object(s)  \x2022  %s", g_doc.Nodes().size(), vba, obj, g_an.verdict.c_str());
    SetStatus(3, b);
    CheckMode();
    if (g_flow) { GraphView_SetGraph(g_graph, FlowGraph()); FlowStatus(); }
    else {                                            // nothing selected automatically that stands out: the flow diagram tells more than the root item
        int sel = Selected();
        bool shown = sel >= 0 && g_doc.Get(sel).kind != NK_ROOT && Highlighted(sel);
        if (!shown) {
            bool macros = !g_an.procs.empty() && !g_an.macroFlow.nodes.empty();
            if (macros) ShowFlow(2);
            else if (g_an.oleFlow.nodes.size() > 1 && !g_an.suspicious.empty()) ShowFlow(1);
            else if (!g_an.macroFlow.nodes.empty()) ShowFlow(2);
        }
    }
}

// Procedure name as written in the source for a (possibly renamed) word, or "".
static std::wstring DefinitionOf(const std::wstring& word) {
    if (word.empty() || !g_loaded) return L"";
    std::wstring orig = word;
    if (g_set.readableNames)
        for (auto& r : g_an.deobf.rename) if (!_wcsicmp(r.second.c_str(), word.c_str())) { orig = r.first; break; }
    for (auto& p : g_an.procs) if (!_wcsicmp(p.name.c_str(), orig.c_str())) return p.name;
    return L"";
}

static void GoToDefinition(const std::wstring& word, bool beep) {
    std::wstring name = DefinitionOf(word);
    for (auto& p : g_an.procs) {
        if (name.empty() || p.name != name) continue;
        ExitFlow();
        SelectNode(p.module);
        if (g_set.hideJunk) ShowNode();            // make sure the view belongs to this module
        CodeView_GotoLine(g_view, p.line);
        CodeView_Highlight(g_view, word);
        SetFocus(g_view);
        SetStatus(0, L"Definition of " + word + L": " + g_doc.Get(p.module).name + L" line " + std::to_wstring(p.line) + L"  (highlighted everywhere)");
        return;
    }
    if (beep) MessageBeep(MB_ICONASTERISK);
}

static void CloseDocument() {
    if (g_editing >= 0) EndEditUi();
    CodeView_SetSource(g_view, nullptr, false);       // the view references node data: drop it first
    SendMessageW(g_tree, WM_SETREDRAW, FALSE, 0);
    TreeView_DeleteAllItems(g_tree);
    SendMessageW(g_tree, WM_SETREDRAW, TRUE, 0);
    GraphView_SetGraph(g_graph, nullptr);
    g_an = Analysis();
    g_doc = Document();
    g_loaded = false;
    SetWindowTextW(g_main, L"OleViewer " OLEVIEW_VERSION);
    for (int i = 0; i < 4; i++) SetStatus(i, L"");
    SetStatus(0, L"Document closed");
    BuildStartTree();
    ShowWelcome();
    CheckMode();
}

static void CmdOpen() {
    wchar_t file[MAX_PATH * 4] = L"";
    OPENFILENAMEW of = { sizeof(of) };
    of.hwndOwner = g_main;
    of.lpstrFilter = L"Office documents\0*.doc;*.dot;*.xls;*.xlt;*.ppt;*.pps;*.msg;*.docx;*.docm;*.dotm;*.xlsx;*.xlsm;*.xlsb;*.pptx;*.pptm;*.rtf;*.vsd;*.pub;*.bin;*.ole\0All files\0*.*\0";
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (GetOpenFileNameW(&of)) OpenFile(file);
}

static bool PickFolder(std::wstring& out) {
    static bool comReady = false;                  // COM is only needed here: initialize on first use
    if (!comReady) comReady = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE));
    IFileOpenDialog* dlg = nullptr;
    bool ok = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        DWORD o; dlg->GetOptions(&o);
        dlg->SetOptions(o | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        dlg->SetTitle(L"Extract to folder");
        IShellItem* it;
        if (SUCCEEDED(dlg->Show(g_main)) && SUCCEEDED(dlg->GetResult(&it))) {
            PWSTR p;
            if (SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH, &p))) { out = p; CoTaskMemFree(p); ok = true; }
            it->Release();
        }
        dlg->Release();
    }
    return ok;
}

static void CmdExtract() {
    int id = Selected();
    if (id < 0) return;
    const Node& n = g_doc.Get(id);
    if (!n.hasData || n.kind == NK_ROOT) { SendMessageW(g_main, WM_COMMAND, IDM_EXTRACT_TREE, 0); return; }
    wchar_t file[MAX_PATH * 4];
    lstrcpynW(file, DefaultExtractName(n).c_str(), MAX_PATH * 4);
    OPENFILENAMEW of = { sizeof(of) };
    of.hwndOwner = g_main;
    of.lpstrFilter = L"All files\0*.*\0";
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.lpstrTitle = L"Extract stream / object";
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetSaveFileNameW(&of)) return;
    if (WriteBytes(file, n.data)) SetStatus(0, L"Saved " + SizeStr(n.data.size()) + L" to " + file);
    else MessageBoxW(g_main, L"Could not write the file.", L"OleViewer", MB_ICONERROR);
}

static void CmdExtractTree(int id) {
    if (id < 0 || !g_loaded) return;
    std::wstring dir;
    if (!PickFolder(dir)) return;
    const Node& n = g_doc.Get(id);
    if (n.kind == NK_ROOT) {
        std::wstring base = n.name;
        size_t dot = base.find_last_of(L'.');
        if (dot != std::wstring::npos) base.erase(dot);
        dir += L"\\" + Document::SafeFileName(base) + L"_extracted";
    }
    int c = ExtractTree(g_doc, id, dir);
    wchar_t b[64]; wsprintfW(b, L"Extracted %d file(s) to ", c);
    SetStatus(0, b + dir);
    if (c && MessageBoxW(g_main, (std::wstring(b) + dir + L"\n\nOpen the folder?").c_str(), L"OleViewer", MB_YESNO | MB_ICONINFORMATION) == IDYES)
        ShellExecuteW(g_main, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

static void Find(bool back) {
    wchar_t b[256];
    GetWindowTextW(g_find, b, 256);
    if (!*b) { SetFocus(g_find); return; }
    if (!CodeView_Find(g_view, b, back)) { MessageBeep(MB_ICONASTERISK); SetStatus(0, std::wstring(L"Not found: ") + b); }
}

// Toolbar: [Code] [OLE flow] [Macro flow] with small drawn icons
static HIMAGELIST MakeToolbarImages(int cx) {
    HIMAGELIST il = ImageList_Create(cx, cx, ILC_COLOR24 | ILC_MASK, 3, 0);
    HDC sdc = GetDC(nullptr), dc = CreateCompatibleDC(sdc);
    const COLORREF key = RGB(255, 0, 255), ink = RGB(0x2B, 0x57, 0x9A), acc = RGB(0xC0, 0x30, 0x30);
    HPEN pen = CreatePen(PS_SOLID, cx >= 24 ? 2 : 1, ink), penA = CreatePen(PS_SOLID, cx >= 24 ? 2 : 1, acc);
    HBRUSH kb = CreateSolidBrush(key), fill = CreateSolidBrush(RGB(0xDC, 0xE8, 0xF8)), fillA = CreateSolidBrush(RGB(0xF8, 0xDC, 0xDC));
    auto box = [&](int x, int y, int w, int h, bool alert) {
        SelectObject(dc, alert ? penA : pen); SelectObject(dc, alert ? fillA : fill);
        Rectangle(dc, x, y, x + w, y + h);
    };
    auto line = [&](int x0, int y0, int x1, int y1) { SelectObject(dc, pen); MoveToEx(dc, x0, y0, nullptr); LineTo(dc, x1, y1); };
    int u = cx / 8 > 0 ? cx / 8 : 1;
    for (int k = 0; k < 3; k++) {
        HBITMAP bmp = CreateCompatibleBitmap(sdc, cx, cx);
        HGDIOBJ old = SelectObject(dc, bmp);
        RECT rc = { 0, 0, cx, cx }; FillRect(dc, &rc, kb);
        if (k == 0) {                                     // code: a page with text lines
            box(u, u / 2, cx - 2 * u, cx - u, false);
            for (int i = 0; i < 4; i++) line(2 * u, 2 * u + i * (cx / 5), cx - 3 * u, 2 * u + i * (cx / 5));
        } else if (k == 1) {                              // OLE flow: one box branching into two
            box(0, cx / 2 - u, 3 * u, 2 * u, false);
            line(3 * u, cx / 2, 4 * u, cx / 2); line(4 * u, 2 * u, 4 * u, cx - 2 * u);
            line(4 * u, 2 * u, 5 * u, 2 * u); line(4 * u, cx - 2 * u, 5 * u, cx - 2 * u);
            box(5 * u, u, 3 * u - 1, 2 * u, false); box(5 * u, cx - 3 * u, 3 * u - 1, 2 * u, true);
        } else {                                          // macro flow: boxes in a chain
            box(u, 0, 3 * u, 2 * u, false); line(2 * u + u / 2, 2 * u, 2 * u + u / 2, 3 * u + u / 2);
            box(u, 3 * u + u / 2, 3 * u, 2 * u, false); line(4 * u, 4 * u + u / 2, 5 * u, 4 * u + u / 2);
            box(5 * u, 3 * u + u / 2, 3 * u - 1, 2 * u, true);
        }
        SelectObject(dc, old);
        ImageList_AddMasked(il, bmp, key);
        DeleteObject(bmp);
    }
    DeleteObject(pen); DeleteObject(penA); DeleteObject(kb); DeleteObject(fill); DeleteObject(fillA);
    DeleteDC(dc); ReleaseDC(nullptr, sdc);
    return il;
}

static void CreateToolbar(HWND parent) {
    g_toolbar = CreateWindowExW(0, TOOLBARCLASSNAMEW, nullptr,
                                WS_CHILD | WS_VISIBLE | TBSTYLE_FLAT | TBSTYLE_LIST | TBSTYLE_TOOLTIPS | CCS_NOPARENTALIGN | CCS_NORESIZE | CCS_NODIVIDER,
                                0, 0, 0, 0, parent, nullptr, g_hi, nullptr);
    SendMessageW(g_toolbar, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    SendMessageW(g_toolbar, TB_SETEXTENDEDSTYLE, 0, TBSTYLE_EX_MIXEDBUTTONS);
    int cx = GetSystemMetrics(SM_CXSMICON);
    SendMessageW(g_toolbar, TB_SETIMAGELIST, 0, (LPARAM)MakeToolbarImages(cx));
    TBBUTTON b[3] = {};
    const wchar_t* txt[3] = { L"Code", L"OLE flow", L"Macro flow" };
    int ids[3] = { IDM_VIEW_CODE, IDM_FLOW_OLE, IDM_FLOW_MACRO };
    for (int i = 0; i < 3; i++) {
        b[i].iBitmap = i; b[i].idCommand = ids[i]; b[i].fsState = TBSTATE_ENABLED; b[i].fsStyle = BTNS_CHECK | BTNS_SHOWTEXT | BTNS_AUTOSIZE;
        b[i].iString = (INT_PTR)SendMessageW(g_toolbar, TB_ADDSTRINGW, 0, (LPARAM)(std::wstring(txt[i]) + L'\0').c_str());
    }
    SendMessageW(g_toolbar, TB_ADDBUTTONSW, 3, (LPARAM)b);
    SendMessageW(g_toolbar, TB_AUTOSIZE, 0, 0);
    DWORD sz = (DWORD)SendMessageW(g_toolbar, TB_GETBUTTONSIZE, 0, 0);
    g_tbH = HIWORD(sz) + 6;
}

static void Layout() {
    RECT r; GetClientRect(g_main, &r);
    SendMessageW(g_status, WM_SIZE, 0, 0);
    RECT sr; GetWindowRect(g_status, &sr);
    int sh = sr.bottom - sr.top, T = g_tbH, h = r.bottom - sh - T;
    if (g_toolbar) MoveWindow(g_toolbar, 0, 0, r.right, T, TRUE);
    if (g_split < 120) g_split = 120;
    if (g_split > r.right - 200) g_split = r.right - 200 > 120 ? r.right - 200 : 120;
    MoveWindow(g_tree, 0, T, g_split, h, TRUE);
    int x = g_split + 5;
    MoveWindow(g_findLabel, x + 6, T + 5, 40, g_findH - 8, TRUE);
    MoveWindow(g_find, x + 48, T + 2, 260, g_findH - 4, TRUE);
    MoveWindow(g_view, x, T + g_findH, r.right - x, h - g_findH, TRUE);
    MoveWindow(g_graph, x, T, r.right - x, h, TRUE);
    if (g_editing >= 0) {
        int bw = MulDiv(g_findH, 3, 1), right = r.right - 4;
        MoveWindow(g_editCancel, right - bw, T + 2, bw, g_findH - 4, TRUE);
        MoveWindow(g_editApply, right - 2 * bw - 6, T + 2, bw, g_findH - 4, TRUE);
        MoveWindow(g_editInfo, x + 6, T + 5, right - 2 * bw - 18 - x, g_findH - 8, TRUE);
        MoveWindow(g_edit, x, T + g_findH, r.right - x, h - g_findH, TRUE);
    }
    int parts[4] = { r.right - 640, r.right - 460, r.right - 330, -1 };
    SendMessageW(g_status, SB_SETPARTS, 4, (LPARAM)parts);
}

static void CheckMode() {
    HMENU m = GetMenu(g_main);
    CheckMenuRadioItem(m, IDM_MODE_AUTO, IDM_MODE_STRINGS, IDM_MODE_AUTO + g_mode, MF_BYCOMMAND);
    CheckMenuItem(m, IDM_FLOW_OLE, MF_BYCOMMAND | (g_flow == 1 ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_FLOW_MACRO, MF_BYCOMMAND | (g_flow == 2 ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_EXPLAIN, MF_BYCOMMAND | (g_set.explainVba ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_HIDEJUNK, MF_BYCOMMAND | (g_set.hideJunk ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_READABLE, MF_BYCOMMAND | (g_set.readableNames ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_WRAP, MF_BYCOMMAND | (g_set.wrapLines ? MF_CHECKED : MF_UNCHECKED));
    if (g_toolbar) {
        SendMessageW(g_toolbar, TB_CHECKBUTTON, IDM_VIEW_CODE, MAKELONG(g_flow == 0 && g_loaded, 0));
        SendMessageW(g_toolbar, TB_CHECKBUTTON, IDM_FLOW_OLE, MAKELONG(g_flow == 1, 0));
        SendMessageW(g_toolbar, TB_CHECKBUTTON, IDM_FLOW_MACRO, MAKELONG(g_flow == 2, 0));
        for (int id : { IDM_VIEW_CODE, IDM_FLOW_OLE, IDM_FLOW_MACRO }) SendMessageW(g_toolbar, TB_ENABLEBUTTON, id, MAKELONG(g_loaded, 0));
    }
}

static HMENU BuildMenu() {
    HMENU bar = CreateMenu(), f = CreatePopupMenu(), e = CreatePopupMenu(), v = CreatePopupMenu(), h = CreatePopupMenu();
    AppendMenuW(f, MF_STRING, IDM_OPEN, L"&Open...\tCtrl+O");
    AppendMenuW(f, MF_STRING, IDM_RELOAD, L"&Reload\tF5");
    AppendMenuW(f, MF_STRING, IDM_CLOSE, L"&Close\tCtrl+W");
    AppendMenuW(f, MF_STRING, IDM_SAVEDOC, L"Save document &as... (edited macros)\tF12");
    AppendMenuW(f, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(f, MF_STRING, IDM_EXTRACT, L"&Extract selected...\tCtrl+S");
    AppendMenuW(f, MF_STRING, IDM_EXTRACT_TREE, L"Extract selected &subtree...\tCtrl+Shift+S");
    AppendMenuW(f, MF_STRING, IDM_EXTRACT_ALL, L"Extract &all...\tCtrl+E");
    AppendMenuW(f, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(f, MF_STRING, IDM_REPORT, L"Export &report (PDF, DOCX, TXT, JSON)...\tCtrl+R");
    AppendMenuW(f, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(f, MF_STRING, IDM_SETTINGS, L"Se&ttings...\tCtrl+,");
    AppendMenuW(f, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(f, MF_STRING, IDM_EXIT, L"E&xit\tAlt+F4");
    AppendMenuW(e, MF_STRING, IDM_COPY, L"&Copy\tCtrl+C");
    AppendMenuW(e, MF_STRING, IDM_SELALL, L"Select &all\tCtrl+A");
    AppendMenuW(e, MF_STRING, IDM_COPYPATH, L"Copy node &path");
    AppendMenuW(e, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(e, MF_STRING, IDM_FIND, L"&Find\tCtrl+F");
    AppendMenuW(e, MF_STRING, IDM_FINDNEXT, L"Find &next\tF3");
    AppendMenuW(e, MF_STRING, IDM_FINDPREV, L"Find pre&vious\tShift+F3");
    AppendMenuW(e, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(e, MF_STRING, IDM_EDITMACRO, L"&Edit macro\tF2");
    AppendMenuW(v, MF_STRING, IDM_MODE_AUTO, L"&Auto detect\tCtrl+1");
    AppendMenuW(v, MF_STRING, IDM_MODE_HEX, L"&Hex dump\tCtrl+2");
    AppendMenuW(v, MF_STRING, IDM_MODE_TEXT, L"&Text\tCtrl+3");
    AppendMenuW(v, MF_STRING, IDM_MODE_XML, L"&XML (formatted)\tCtrl+4");
    AppendMenuW(v, MF_STRING, IDM_MODE_VBA, L"&VBA / Basic\tCtrl+5");
    AppendMenuW(v, MF_STRING, IDM_MODE_STRINGS, L"&Strings\tCtrl+6");
    AppendMenuW(v, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(v, MF_STRING, IDM_EXPLAIN, L"&Explain macro lines\tCtrl+M");
    AppendMenuW(v, MF_STRING, IDM_HIDEJUNK, L"Hide &junk lines\tCtrl+J");
    AppendMenuW(v, MF_STRING, IDM_READABLE, L"Readable &names\tCtrl+N");
    AppendMenuW(v, MF_STRING, IDM_WRAP, L"&Wrap long lines\tCtrl+L");
    AppendMenuW(v, MF_STRING, IDM_DECODED, L"&Decoded commands\tCtrl+9");
    AppendMenuW(v, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(v, MF_STRING, IDM_FLOW_OLE, L"&OLE flow diagram\tCtrl+7");
    AppendMenuW(v, MF_STRING, IDM_FLOW_MACRO, L"&Macro flow diagram\tCtrl+8");
    AppendMenuW(v, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(v, MF_STRING, IDM_NEXTVBA, L"Next &macro module\tF8");
    AppendMenuW(v, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(v, MF_STRING, IDM_ZOOMIN, L"Zoom &in\tCtrl++");
    AppendMenuW(v, MF_STRING, IDM_ZOOMOUT, L"Zoom &out\tCtrl+-");
    AppendMenuW(v, MF_STRING, IDM_ZOOMRESET, L"&Reset zoom\tCtrl+0");
    AppendMenuW(h, MF_STRING, IDM_DISCLAIMER, L"&Disclaimer...");
    AppendMenuW(h, MF_STRING, IDM_ABOUT, L"&About OleViewer...");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)f, L"&File");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)e, L"&Edit");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)v, L"&View");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)h, L"&Help");
    return bar;
}

static HACCEL BuildAccel() {
    ACCEL a[] = {
        { FVIRTKEY, VK_ESCAPE, IDM_ESCAPE }, { FCONTROL | FVIRTKEY, 'O', IDM_OPEN }, { FVIRTKEY, VK_F5, IDM_RELOAD },
        { FCONTROL | FVIRTKEY, 'S', IDM_EXTRACT }, { FCONTROL | FSHIFT | FVIRTKEY, 'S', IDM_EXTRACT_TREE },
        { FCONTROL | FVIRTKEY, 'E', IDM_EXTRACT_ALL }, { FCONTROL | FVIRTKEY, 'F', IDM_FIND },
        { FVIRTKEY, VK_F3, IDM_FINDNEXT }, { FSHIFT | FVIRTKEY, VK_F3, IDM_FINDPREV }, { FVIRTKEY, VK_F8, IDM_NEXTVBA },
        { FCONTROL | FVIRTKEY, '1', IDM_MODE_AUTO }, { FCONTROL | FVIRTKEY, '2', IDM_MODE_HEX },
        { FCONTROL | FVIRTKEY, '3', IDM_MODE_TEXT }, { FCONTROL | FVIRTKEY, '4', IDM_MODE_XML },
        { FCONTROL | FVIRTKEY, '5', IDM_MODE_VBA }, { FCONTROL | FVIRTKEY, '6', IDM_MODE_STRINGS },
        { FCONTROL | FVIRTKEY, VK_OEM_PLUS, IDM_ZOOMIN }, { FCONTROL | FVIRTKEY, VK_ADD, IDM_ZOOMIN },
        { FCONTROL | FVIRTKEY, VK_OEM_MINUS, IDM_ZOOMOUT }, { FCONTROL | FVIRTKEY, VK_SUBTRACT, IDM_ZOOMOUT },
        { FCONTROL | FVIRTKEY, '0', IDM_ZOOMRESET },
        { FCONTROL | FVIRTKEY, '7', IDM_FLOW_OLE }, { FCONTROL | FVIRTKEY, '8', IDM_FLOW_MACRO }, { FCONTROL | FVIRTKEY, 'R', IDM_REPORT },
        { FCONTROL | FVIRTKEY, 'W', IDM_CLOSE }, { FCONTROL | FVIRTKEY, VK_F4, IDM_CLOSE }, { FCONTROL | FVIRTKEY, VK_OEM_COMMA, IDM_SETTINGS },
        { FCONTROL | FVIRTKEY, 'C', IDM_COPY }, { FCONTROL | FVIRTKEY, 'A', IDM_SELALL },
        { FVIRTKEY, VK_F2, IDM_EDITMACRO }, { FVIRTKEY, VK_F12, IDM_SAVEDOC }, { FCONTROL | FVIRTKEY, 'M', IDM_EXPLAIN },
        { FCONTROL | FVIRTKEY, 'L', IDM_WRAP }, { FCONTROL | FVIRTKEY, 'J', IDM_HIDEJUNK }, { FCONTROL | FVIRTKEY, 'N', IDM_READABLE }, { FCONTROL | FVIRTKEY, '9', IDM_DECODED },
    };
    return CreateAcceleratorTableW(a, sizeof(a) / sizeof(a[0]));
}

static LRESULT CALLBACK FindEditProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_KEYDOWN && w == VK_RETURN) { Find(GetKeyState(VK_SHIFT) < 0); return 0; }
    if (m == WM_KEYDOWN && w == VK_ESCAPE) { SetFocus(g_view); return 0; }
    if (m == WM_CHAR && (w == VK_RETURN || w == VK_ESCAPE)) return 0;
    return CallWindowProcW(g_findOrigProc, h, m, w, l);
}

static void TreeContextMenu(LPARAM lp) {
    POINT pt = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
    if (pt.x == -1) { RECT r; GetWindowRect(g_tree, &r); pt.x = r.left + 20; pt.y = r.top + 20; }
    else {
        TVHITTESTINFO hti = {}; hti.pt = pt;
        ScreenToClient(g_tree, &hti.pt);
        HTREEITEM it = TreeView_HitTest(g_tree, &hti);
        if (it) TreeView_SelectItem(g_tree, it);
    }
    HMENU m = CreatePopupMenu();
    int id = Selected();
    bool data = id >= 0 && g_doc.Get(id).hasData && g_doc.Get(id).kind != NK_ROOT;
    AppendMenuW(m, MF_STRING | (data ? 0 : MF_GRAYED), IDM_EXTRACT, L"Extract to file...");
    AppendMenuW(m, MF_STRING | (id >= 0 ? 0 : MF_GRAYED), IDM_EXTRACT_TREE, L"Extract subtree to folder...");
    AppendMenuW(m, MF_STRING | (id >= 0 ? 0 : MF_GRAYED), IDM_COPYPATH, L"Copy path");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (g_loaded ? 0 : MF_GRAYED), IDM_TREE_EXPAND, L"Expand all");
    AppendMenuW(m, MF_STRING | (g_loaded ? 0 : MF_GRAYED), IDM_TREE_COLLAPSE, L"Collapse all");
    TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_main, nullptr);
    DestroyMenu(m);
}

static LRESULT TreeCustomDraw(NMTVCUSTOMDRAW* cd) {
    if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
    if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
        int id = (int)cd->nmcd.lItemlParam;
        if (cd->nmcd.lItemlParam == kDecodedItem && !(cd->nmcd.uItemState & CDIS_SELECTED)) { cd->clrText = RGB(0xC0, 0x20, 0x20); return CDRF_NEWFONT; }
        if (Highlighted(id)) {                           // RTF inside OOXML, or a URL / suspicious code: red
            if (!(cd->nmcd.uItemState & CDIS_SELECTED)) cd->clrText = RGB(0xC0, 0x10, 0x10);
            return CDRF_NEWFONT;
        }
        if (id < 0 || id >= (int)g_doc.Nodes().size() || (cd->nmcd.uItemState & CDIS_SELECTED)) return CDRF_DODEFAULT;
        switch (g_doc.Get(id).kind) {
        case NK_VBA: case NK_XLM: case NK_ASM: cd->clrText = RGB(0xC0, 0x20, 0x20); break;
        case NK_PAYLOAD: case NK_OBJECT: case NK_VARS: cd->clrText = RGB(0xC0, 0x60, 0x00); break;
        case NK_STORAGE: case NK_FOLDER: case NK_ROOT: cd->clrText = RGB(0x10, 0x40, 0x90); break;
        default: break;
        }
        return CDRF_NEWFONT;
    }
    return CDRF_DODEFAULT;
}

// ------------------------------------------------------------------ report / diagram export
static std::wstring BaseName() {
    std::wstring b = g_doc.Get(0).name;
    size_t dot = b.find_last_of(L'.');
    if (dot != std::wstring::npos) b.erase(dot);
    return Document::SafeFileName(b);
}

static void CmdReport() {
    wchar_t file[MAX_PATH * 4];
    lstrcpynW(file, (BaseName() + L"_report.pdf").c_str(), MAX_PATH * 4);
    OPENFILENAMEW of = { sizeof(of) };
    of.hwndOwner = g_main;
    of.lpstrFilter = L"PDF report (*.pdf)\0*.pdf\0Word document (*.docx)\0*.docx\0Text report (*.txt)\0*.txt\0JSON (*.json)\0*.json\0";
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.lpstrTitle = L"Export analysis report";
    of.lpstrDefExt = L"pdf";
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetSaveFileNameW(&of)) return;
    std::wstring path = file;
    static const ReportFormat byFilter[] = { RF_PDF, RF_DOCX, RF_TEXT, RF_JSON };
    static const wchar_t* extOf[] = { L".pdf", L".docx", L".txt", L".json" };
    ReportFormat rf = ReportFormatFromPath(path);
    size_t dot = path.find_last_of(L'.');
    std::wstring ext = dot == std::wstring::npos ? L"" : path.substr(dot);
    bool known = !_wcsicmp(ext.c_str(), L".pdf") || !_wcsicmp(ext.c_str(), L".docx") || !_wcsicmp(ext.c_str(), L".txt") || !_wcsicmp(ext.c_str(), L".json");
    if (!known && of.nFilterIndex >= 1 && of.nFilterIndex <= 4) { rf = byFilter[of.nFilterIndex - 1]; path += extOf[of.nFilterIndex - 1]; }
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    std::wstring err;
    ReportOptions ro;
    if (!WriteReport(g_doc, g_an, path, rf, ro, err)) { MessageBoxW(g_main, err.c_str(), L"Export report", MB_ICONERROR); return; }
    SetStatus(0, L"Report saved: " + path);
    if (MessageBoxW(g_main, (L"Report saved:\n" + path + L"\n\nOpen it now?").c_str(), L"Export report", MB_YESNO | MB_ICONINFORMATION) == IDYES)
        ShellExecuteW(g_main, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

static void CmdSavePng() {
    const Graph* g = FlowGraph();
    if (!g_loaded || !g || g->nodes.empty()) return;
    wchar_t file[MAX_PATH * 4];
    lstrcpynW(file, (BaseName() + (g_flow == 1 ? L"_ole_flow.png" : L"_macro_flow.png")).c_str(), MAX_PATH * 4);
    OPENFILENAMEW of = { sizeof(of) };
    of.hwndOwner = g_main;
    of.lpstrFilter = L"PNG image (*.png)\0*.png\0";
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.lpstrDefExt = L"png";
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetSaveFileNameW(&of)) return;
    Bytes png;
    if (RenderGraphPng(*g, 2.0f, png) && WriteBytes(file, png)) SetStatus(0, std::wstring(L"Diagram saved: ") + file);
    else MessageBoxW(g_main, L"Could not save the diagram.", L"Save diagram", MB_ICONERROR);
}

// ------------------------------------------------------------------ About dialog
static INT_PTR CALLBACK AboutProc(HWND d, UINT m, WPARAM w, LPARAM l) {
    static HFONT titleFont;
    static HICON bigIcon;
    static HBRUSH white;
    static int footerTop;
    if (DialogDragHitTest(d, m, l)) return TRUE;
    switch (m) {
    case WM_INITDIALOG: {
        ApplyWindowAnimation(d);
        white = CreateSolidBrush(RGB(255, 255, 255));
        HDC sdc = GetDC(d);
        int ic = MulDiv(48, GetDeviceCaps(sdc, LOGPIXELSY), 96);
        ReleaseDC(d, sdc);
        LoadIconWithScaleDown(g_hi, MAKEINTRESOURCEW(IDI_APP), ic, ic, &bigIcon);
        SendDlgItemMessageW(d, IDC_ABOUT_ICON, STM_SETICON, (WPARAM)bigIcon, 0);
        LOGFONTW lf = {};
        GetObjectW((HFONT)SendMessageW(d, WM_GETFONT, 0, 0), sizeof(lf), &lf);
        lf.lfHeight = lf.lfHeight * 2; lf.lfWeight = FW_SEMIBOLD;
        titleFont = CreateFontIndirectW(&lf);
        SendDlgItemMessageW(d, IDC_ABOUT_TITLE, WM_SETFONT, (WPARAM)titleFont, 0);

        SetWindowTextW(d, L"About " WIDEN(APP_NAME));
        SetDlgItemTextW(d, IDC_ABOUT_TITLE, WIDEN(APP_NAME));
#if defined(_M_ARM64)
        const wchar_t* arch = L"ARM64";
#elif defined(_WIN64)
        const wchar_t* arch = L"x64";
#else
        const wchar_t* arch = L"x86";
#endif
        std::wstring ver = L"Version " OLEVIEW_VERSION L"  \x2022  ";
        ver += arch;
        ver += L"  \x2022  built " WIDEN(__DATE__);
        SetDlgItemTextW(d, IDC_ABOUT_VERSION, ver.c_str());
        SetDlgItemTextW(d, IDC_ABOUT_DESC, WIDEN(APP_DESCRIPTION) L". Portable, no installation required.");
        SetDlgItemTextW(d, IDC_ABOUT_FORMATS,
            L"Formats:  OLE2 / CFB  \x2022  OOXML (ZIP)  \x2022  RTF \\objdata\n"
            L"Decodes:  VBA macros  \x2022  Ole10Native packages  \x2022  nested objects");
        SetDlgItemTextW(d, IDC_ABOUT_LINK, L"<a href=\"" WIDEN(APP_GITHUB_URL) L"\">" WIDEN(APP_GITHUB_URL) L"</a>");
        RECT r = { 0, 142, 0, 0 };                   // footer band starts at 142 DLU
        MapDialogRect(d, &r);
        footerTop = r.top;
        SetFocus(GetDlgItem(d, IDOK));
        return FALSE;                                // focus set manually
    }
    case WM_CTLCOLORDLG: return (INT_PTR)white;
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        int id = GetDlgCtrlID((HWND)l);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, id == IDC_ABOUT_TITLE ? RGB(0x1E, 0x5A, 0xAA)
                       : (id == IDC_ABOUT_VERSION || id == IDC_ABOUT_INFO || id == IDC_ABOUT_FORMATS) ? RGB(0x60, 0x60, 0x60)
                       : RGB(0x20, 0x20, 0x20));
        return (INT_PTR)white;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(d, &ps);
        RECT rc; GetClientRect(d, &rc);
        RECT foot = { 0, footerTop, rc.right, rc.bottom };
        FillRect(dc, &foot, GetSysColorBrush(COLOR_BTNFACE));
        RECT line = { 0, footerTop, rc.right, footerTop + 1 };
        HBRUSH b = CreateSolidBrush(RGB(0xDF, 0xDF, 0xDF)); FillRect(dc, &line, b); DeleteObject(b);
        EndPaint(d, &ps);
        return TRUE;
    }
    case WM_NOTIFY: {
        NMHDR* nh = (NMHDR*)l;
        if (nh->idFrom == IDC_ABOUT_LINK && (nh->code == NM_CLICK || nh->code == NM_RETURN)) {
            ShellExecuteW(d, L"open", ((NMLINK*)l)->item.szUrl, nullptr, nullptr, SW_SHOWNORMAL);
            return TRUE;
        }
        break;
    }
    case WM_COMMAND:
        if (LOWORD(w) == IDC_ABOUT_CLI) {
            MessageBoxW(d, CliUsage().c_str(), L"OleViewer - command line", MB_ICONINFORMATION);
            return TRUE;
        }
        if (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL) {
            EndDialog(d, 0);
            DeleteObject(titleFont); DeleteObject(white); DestroyIcon(bigIcon);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

// ------------------------------------------------------------------ drag & drop
static void OnDropFiles(HDROP drop) {
    UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
    wchar_t exe[MAX_PATH * 2];
    GetModuleFileNameW(nullptr, exe, MAX_PATH * 2);
    std::wstring first;
    for (UINT i = 0; i < count; i++) {
        wchar_t f[MAX_PATH * 4];
        if (!DragQueryFileW(drop, i, f, MAX_PATH * 4)) continue;
        DWORD a = GetFileAttributesW(f);
        if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (first.empty()) { first = f; continue; }
        // Additional files open in their own windows.
        std::wstring arg = L"\"" + std::wstring(f) + L"\"";
        ShellExecuteW(g_main, L"open", exe, arg.c_str(), nullptr, SW_SHOWNORMAL);
    }
    DragFinish(drop);
    SetForegroundWindow(g_main);
    if (!first.empty()) OpenFile(first);
    else MessageBeep(MB_ICONASTERISK);
}

// ------------------------------------------------------------------ settings / window behaviour
#define WM_APP_OPENFILE (WM_APP + 1)
static WNDPROC g_statusOrigProc;
static bool g_eatAltUp = false;
static std::wstring g_pendingFile;

static void ApplyTreeStyle() {
    // Explorer look always; the animated extras only when animations are allowed.
    DWORD ex = TVS_EX_DOUBLEBUFFER;
    if (!g_set.noTreeAnim) ex |= TVS_EX_FADEINOUTEXPANDOS;
    TreeView_SetExtendedStyle(g_tree, ex, TVS_EX_DOUBLEBUFFER | TVS_EX_FADEINOUTEXPANDOS | TVS_EX_AUTOHSCROLL);
}

static void ApplySettings() {
    ApplyWindowAnimation(g_main);
    ApplyTreeStyle();
    CodeView_SetFontPt(g_view, g_set.fontPt);
    CodeView_SetWindowDrag(g_view, g_set.dragAnywhere);
}

static bool InSplitter(HWND h, POINT screen) {
    ScreenToClient(h, &screen);
    return screen.x >= g_split && screen.x < g_split + 5;
}

// Status bar: let clicks fall through to the main window (-> caption drag), keep the size grip.
static LRESULT CALLBACK StatusProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    LRESULT r = CallWindowProcW(g_statusOrigProc, h, m, w, l);
    if (m == WM_NCHITTEST && r == HTCLIENT && g_set.dragAnywhere) return HTTRANSPARENT;
    return r;
}

static void SaveWindowState() {
    if (!g_set.rememberPos) { g_set.Save(); return; }
    WINDOWPLACEMENT wp = { sizeof(wp) };
    if (GetWindowPlacement(g_main, &wp)) {
        RECT& r = wp.rcNormalPosition;
        g_set.x = r.left; g_set.y = r.top; g_set.w = r.right - r.left; g_set.h = r.bottom - r.top;
        g_set.maximized = wp.showCmd == SW_SHOWMAXIMIZED || (wp.flags & WPF_RESTORETOMAXIMIZED);
    }
    g_set.split = g_split;
    g_set.Save();
}

// Shows the main window at its remembered place (if still on a monitor), else the default.
static void ShowMainWindow(HWND h, int nCmdShow) {
    ApplyWindowAnimation(h);                       // must precede the first show to skip the open transition
    if (g_set.rememberPos && g_set.w > 200 && g_set.h > 150) {
        WINDOWPLACEMENT wp = { sizeof(wp) };
        wp.rcNormalPosition = { g_set.x, g_set.y, g_set.x + g_set.w, g_set.y + g_set.h };
        if (MonitorFromRect(&wp.rcNormalPosition, MONITOR_DEFAULTTONULL)) {
            wp.showCmd = g_set.maximized ? SW_SHOWMAXIMIZED : (nCmdShow == SW_SHOWMINNOACTIVE || nCmdShow == SW_MINIMIZE ? nCmdShow : SW_SHOWNORMAL);
            SetWindowPlacement(h, &wp);
            return;
        }
    }
    ShowWindow(h, nCmdShow);
}

// Alt+left-drag on any child moves the window; also swallows the Alt release so the menu bar
// does not get activated afterwards. Returns true when the message was consumed.
static void BeginWindowDrag() {
    if (IsZoomed(g_main)) return;
    POINT p; GetCursorPos(&p);
    ReleaseCapture();
    SendMessageW(g_main, WM_NCLBUTTONDOWN, HTCAPTION, MAKELPARAM(p.x, p.y));
}

static bool HandleAltDrag(const MSG& msg) {
    if (msg.message == WM_SYSKEYUP && msg.wParam == VK_MENU && g_eatAltUp) { g_eatAltUp = false; return true; }
    // Tree: pressing on empty space (below the items or right of a label) moves the window.
    if (msg.message == WM_LBUTTONDOWN && msg.hwnd == g_tree && g_set.dragAnywhere && GetKeyState(VK_MENU) >= 0) {
        TVHITTESTINFO hti = {};
        hti.pt = { GET_X_LPARAM(msg.lParam), GET_Y_LPARAM(msg.lParam) };
        if (!TreeView_HitTest(g_tree, &hti) || (hti.flags & (TVHT_NOWHERE | TVHT_ONITEMRIGHT))) {
            SetFocus(g_tree);
            BeginWindowDrag();
            return true;
        }
    }
    if (msg.message != WM_LBUTTONDOWN || !g_set.dragAnywhere || GetKeyState(VK_MENU) >= 0) return false;
    if (msg.hwnd != g_main && !IsChild(g_main, msg.hwnd)) return false;
    if (IsZoomed(g_main)) return false;
    POINT p; GetCursorPos(&p);
    ReleaseCapture();
    g_eatAltUp = true;
    SendMessageW(g_main, WM_NCLBUTTONDOWN, HTCAPTION, MAKELPARAM(p.x, p.y));
    return true;
}

static LRESULT CALLBACK MainProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        g_main = h;
        g_tree = CreateWindowExW(0, WC_TREEVIEWW, nullptr, WS_CHILD | WS_VISIBLE | WS_TABSTOP | TVS_HASBUTTONS | TVS_HASLINES |
                                 TVS_LINESATROOT | TVS_SHOWSELALWAYS, 0, 0, 0, 0, h, (HMENU)ID_TREE, g_hi, nullptr);
        SetWindowTheme(g_tree, L"Explorer", nullptr);
        SetWindowSubclass(g_tree, TreeSubProc, 1, 0);
        g_graph = CreateWindowExW(0, GV_CLASS, nullptr, WS_CHILD | WS_TABSTOP, 0, 0, 0, 0, h, nullptr, g_hi, nullptr);
        g_view = CreateWindowExW(0, CV_CLASS, nullptr, WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP,
                                 0, 0, 0, 0, h, (HMENU)ID_VIEW, g_hi, nullptr);
        CodeView_SetWrap(g_view, g_set.wrapLines);
        CreateToolbar(h);
        g_findLabel = CreateWindowExW(0, L"STATIC", L"Find:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, 0, 0, 0, 0, h, (HMENU)ID_FINDLABEL, g_hi, nullptr);
        g_find = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", nullptr, WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                 0, 0, 0, 0, h, (HMENU)ID_FINDEDIT, g_hi, nullptr);
        SendMessageW(g_find, EM_SETCUEBANNER, TRUE, (LPARAM)L"Enter = next, Shift+Enter = previous");
        g_findOrigProc = (WNDPROC)SetWindowLongPtrW(g_find, GWLP_WNDPROC, (LONG_PTR)FindEditProc);
        g_edit = CreateWindowExW(0, L"EDIT", nullptr, WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL |
                                 ES_AUTOHSCROLL | ES_WANTRETURN | ES_NOHIDESEL, 0, 0, 0, 0, h, (HMENU)ID_MACROEDIT, g_hi, nullptr);
        SendMessageW(g_edit, EM_SETLIMITTEXT, 0x7FFFFFFE, 0);
        g_editOrigProc = (WNDPROC)SetWindowLongPtrW(g_edit, GWLP_WNDPROC, (LONG_PTR)MacroEditProc);
        g_editBrush = CreateSolidBrush(RGB(0x1E, 0x1E, 0x1E));
        g_editInfo = CreateWindowExW(0, L"STATIC", nullptr, WS_CHILD | SS_CENTERIMAGE | SS_ENDELLIPSIS, 0, 0, 0, 0, h, nullptr, g_hi, nullptr);
        g_editApply = CreateWindowExW(0, L"BUTTON", L"&Apply", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 0, 0, h, (HMENU)IDM_EDIT_APPLY, g_hi, nullptr);
        g_editCancel = CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 0, 0, h, (HMENU)IDM_EDIT_CANCEL, g_hi, nullptr);
        g_status = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr, WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, h, (HMENU)ID_STATUS, g_hi, nullptr);
        g_statusOrigProc = (WNDPROC)SetWindowLongPtrW(g_status, GWLP_WNDPROC, (LONG_PTR)StatusProc);
        NONCLIENTMETRICSW nm = { sizeof(nm) };
        SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(nm), &nm, 0);
        g_uiFont = CreateFontIndirectW(&nm.lfMessageFont);
        for (HWND c : { g_tree, g_find, g_findLabel, g_status, g_editInfo, g_editApply, g_editCancel }) SendMessageW(c, WM_SETFONT, (WPARAM)g_uiFont, 0);
        HDC dc = GetDC(h);
        int dpi = GetDeviceCaps(dc, LOGPIXELSY);
        ReleaseDC(h, dc);
        g_split = (g_set.rememberPos && g_set.split > 0) ? g_set.split : MulDiv(300, dpi, 96);
        g_findH = MulDiv(28, dpi, 96);
        g_mode = (ViewHint)g_set.defaultMode;
        ApplyTreeStyle();
        CodeView_SetFontPt(g_view, g_set.fontPt);
        CodeView_SetWindowDrag(g_view, g_set.dragAnywhere);
        CreateImageList();
        // WS_EX_ACCEPTFILES is set at creation (same as DragAcceptFiles, without loading shell32 at startup).
        // Allow drops from Explorer even when OleViewer runs elevated (UIPI).
        ChangeWindowMessageFilterEx(h, WM_DROPFILES, MSGFLT_ALLOW, nullptr);
        ChangeWindowMessageFilterEx(h, WM_COPYDATA, MSGFLT_ALLOW, nullptr);
        ChangeWindowMessageFilterEx(h, 0x0049 /*WM_COPYGLOBALDATA*/, MSGFLT_ALLOW, nullptr);
        CheckMode();
        return 0;
    }
    case WM_SIZE: Layout(); return 0;
    case WM_CTLCOLOREDIT:
        if ((HWND)l == g_edit) {
            SetTextColor((HDC)w, RGB(0xD4, 0xD4, 0xD4));
            SetBkColor((HDC)w, RGB(0x1E, 0x1E, 0x1E));
            return (LRESULT)g_editBrush;
        }
        break;
    case WM_CLOSE: if (ConfirmUnsaved()) DestroyWindow(h); return 0;
    case WM_NCHITTEST: {
        LRESULT r = DefWindowProcW(h, m, w, l);
        if (r == HTCLIENT && g_set.dragAnywhere && !IsZoomed(h)) {
            POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
            if (!InSplitter(h, p)) return HTCAPTION;
        }
        return r;
    }
    case WM_INITMENUPOPUP: {
        HMENU pm = (HMENU)w;
        UINT st = g_loaded ? MF_ENABLED : MF_GRAYED;
        for (UINT id : { IDM_CLOSE, IDM_RELOAD, IDM_EXTRACT, IDM_EXTRACT_TREE, IDM_EXTRACT_ALL, IDM_COPYPATH, IDM_REPORT })
            EnableMenuItem(pm, id, MF_BYCOMMAND | st);
        int sel = Selected();
        EnableMenuItem(pm, IDM_EDITMACRO, MF_BYCOMMAND | (g_loaded && sel >= 0 && g_doc.Get(sel).kind == NK_VBA ? MF_ENABLED : MF_GRAYED));
        EnableMenuItem(pm, IDM_SAVEDOC, MF_BYCOMMAND | (g_loaded && (g_doc.Modified() || g_editing >= 0) ? MF_ENABLED : MF_GRAYED));
        return 0;
    }
    case WM_APP_TREELEFT: TreeToLeft(); return 0;
    case WM_APP_OPENFILE:
        if (!g_pendingFile.empty()) { std::wstring f; f.swap(g_pendingFile); OpenFile(f); }
        return 0;
    case WM_SETCURSOR: {
        POINT p; GetCursorPos(&p); ScreenToClient(h, &p);
        if (LOWORD(l) == HTCLIENT && p.x >= g_split && p.x < g_split + 5) { SetCursor(LoadCursor(nullptr, IDC_SIZEWE)); return TRUE; }
        break;
    }
    case WM_LBUTTONDOWN:
        if (GET_X_LPARAM(l) >= g_split && GET_X_LPARAM(l) < g_split + 5) { g_splitting = true; SetCapture(h); }
        return 0;
    case WM_MOUSEMOVE: if (g_splitting) { g_split = GET_X_LPARAM(l); Layout(); } return 0;
    case WM_LBUTTONUP: if (g_splitting) { g_splitting = false; ReleaseCapture(); } return 0;
    case WM_SETFOCUS: SetFocus(g_tree); return 0;
    case WM_DROPFILES: OnDropFiles((HDROP)w); return 0;
    case WM_CONTEXTMENU:
        if ((HWND)w == g_tree) { TreeContextMenu(l); return 0; }
        if ((HWND)w == g_view) {
            POINT pt = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
            if (pt.x == -1) { RECT r; GetWindowRect(g_view, &r); pt.x = r.left + 40; pt.y = r.top + 40; }
            bool sel = CodeView_HasSelection(g_view), any = g_loaded && Selected() >= 0;
            int id = Selected();
            bool vba = any && g_doc.Get(id).kind == NK_VBA, xlm = any && g_doc.Get(id).kind == NK_XLM;
            std::wstring s = sel ? CodeView_SelectedText(g_view) : L"";
            HMENU m = CreatePopupMenu();
            AppendMenuW(m, MF_STRING | (sel ? 0 : MF_GRAYED), IDM_COPY, L"&Copy\tCtrl+C");
            AppendMenuW(m, MF_STRING | (any ? 0 : MF_GRAYED), IDM_COPYLINE, sel ? L"Copy whole &lines" : L"Copy &line");
            AppendMenuW(m, MF_STRING | (any ? 0 : MF_GRAYED), IDM_COPYALL, L"Copy &all");
            AppendMenuW(m, MF_STRING | (any ? 0 : MF_GRAYED), IDM_SELALL, L"Select a&ll\tCtrl+A");
            if (sel && s.size() <= 80 && s.find(L'\n') == std::wstring::npos) {
                std::wstring label = L"&Find \"" + s + L"\"";
                for (size_t k = 0; (k = label.find(L'&', k + 1)) != std::wstring::npos; k++) label.insert(k, 1, L'&');
                AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(m, MF_STRING, IDM_FINDSEL, label.c_str());
            }
            if (any) {
                AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
                if (vba) {
                    std::wstring word = CodeView_WordAtCaret(g_view);
                    if (!DefinitionOf(word).empty()) {
                        std::wstring label = L"&Go to definition of " + word + L"\tDouble-click";
                        AppendMenuW(m, MF_STRING, IDM_GOTODEF, label.c_str());
                    }
                    AppendMenuW(m, MF_STRING | (g_set.explainVba ? MF_CHECKED : 0), IDM_EXPLAIN, L"E&xplain macro lines\tCtrl+M");
                    AppendMenuW(m, MF_STRING | (g_set.hideJunk ? MF_CHECKED : 0), IDM_HIDEJUNK, L"Hide &junk lines\tCtrl+J");
                    AppendMenuW(m, MF_STRING | (g_set.readableNames ? MF_CHECKED : 0), IDM_READABLE, L"Readable &names\tCtrl+N");
                    AppendMenuW(m, MF_STRING, IDM_EDITMACRO, L"&Edit macro\tF2");
                }
                if (xlm) AppendMenuW(m, MF_STRING | (g_set.explainVba ? MF_CHECKED : 0), IDM_EXPLAIN, L"E&xplain macro lines\tCtrl+M");
                bool data = g_doc.Get(id).hasData && g_doc.Get(id).kind != NK_ROOT;
                AppendMenuW(m, MF_STRING | (data ? 0 : MF_GRAYED), IDM_EXTRACT, L"E&xtract to file...\tCtrl+S");
            }
            TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, h, nullptr);
            DestroyMenu(m);
            return 0;
        }
        if ((HWND)w == g_graph) {
            POINT pt = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
            if (pt.x == -1) { RECT r; GetWindowRect(g_graph, &r); pt.x = r.left + 20; pt.y = r.top + 40; }
            HMENU m = CreatePopupMenu();
            UINT en = g_loaded && FlowGraph() && !FlowGraph()->nodes.empty() ? 0 : MF_GRAYED;
            AppendMenuW(m, MF_STRING, IDM_FIT, L"&Fit to window\tCtrl+0");
            AppendMenuW(m, MF_STRING | en, IDM_SAVEPNG, L"Save diagram as &PNG...");
            AppendMenuW(m, MF_STRING | (g_loaded ? 0 : MF_GRAYED), IDM_REPORT, L"Export &report...");
            AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(m, MF_STRING, IDM_FLOW_OLE, L"&OLE flow");
            AppendMenuW(m, MF_STRING, IDM_FLOW_MACRO, L"&Macro flow");
            CheckMenuItem(m, g_flow == 1 ? IDM_FLOW_OLE : IDM_FLOW_MACRO, MF_BYCOMMAND | MF_CHECKED);
            TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, h, nullptr);
            DestroyMenu(m);
            return 0;
        }
        break;
    case GVN_ACTIVATE: {
        const Graph* g = FlowGraph();
        if (!g || (size_t)w >= g->nodes.size()) return 0;
        const GNode n = g->nodes[w];                      // copy: leaving the flow view may rebuild nothing, but be safe
        int node = n.tnode, line = n.tline;
        if (node == GT_DECODED && !g_decodedItem) node = -1;
        if (node < 0 && node != GT_DECODED) {                // older nodes: tree item or VBA procedure
            if (g_flow == 1 && n.ref >= 0) node = n.ref;
            else if (g_flow == 2 && n.ref >= 0 && n.ref < (int)g_an.procs.size()) { node = g_an.procs[n.ref].module; line = (int)g_an.procs[n.ref].line; }
        }
        if (node < 0 && node != GT_DECODED) { SetStatus(0, L"No code behind \"" + n.title + L"\" (it is a step in the attack, not a part of the file)"); return 0; }
        bool same = SelectedParam() == (node == GT_DECODED ? kDecodedItem : (LPARAM)node);   // no selection change = no refresh from the tree
        ExitFlow();
        if (node == GT_DECODED) { TreeView_SelectItem(g_tree, g_decodedItem); TreeView_EnsureVisible(g_tree, g_decodedItem); }
        else SelectNode(node);
        if (same) ShowNode();
        if (line > 0) CodeView_GotoLine(g_view, (size_t)line);
        bool found = n.tfind.empty();
        for (size_t s = 0; s < n.tfind.size();) {
            size_t e = n.tfind.find(L'\n', s);
            std::wstring piece = n.tfind.substr(s, e == std::wstring::npos ? std::wstring::npos : e - s);
            if (!piece.empty() && CodeView_Find(g_view, piece, false)) found = true;
            if (e == std::wstring::npos) break;
            s = e + 1;
        }
        SetStatus(0, found ? L"Showing the code behind \"" + n.title + L"\"" : L"Showing \"" + n.title + L"\" (the exact text was not found in this view)");
        SetFocus(g_view);
        return 0;
    }
    case WM_NOTIFY: {
        NMHDR* nh = (NMHDR*)l;
        if (nh->idFrom == ID_TREE) {
            if (nh->code == TVN_BEGINDRAGW || nh->code == TVN_BEGINRDRAGW) { if (g_set.dragAnywhere) BeginWindowDrag(); return 0; }
            if (nh->code == TVN_SELCHANGINGW && g_editing >= 0) return LeaveEdit() ? FALSE : TRUE;
            if (nh->code == TVN_SELCHANGEDW) { if (((NMTREEVIEWW*)l)->action != TVC_UNKNOWN) ExitFlow(); ShowNode(); PostMessageW(h, WM_APP_TREELEFT, 0, 0); }
            else if (nh->code == TVN_ITEMEXPANDEDW) PostMessageW(h, WM_APP_TREELEFT, 0, 0);
            else if (nh->code == NM_CUSTOMDRAW) return TreeCustomDraw((NMTVCUSTOMDRAW*)l);
            else if (nh->code == NM_DBLCLK && !g_loaded) ActivateStartItem();
            else if (nh->code == TVN_KEYDOWN && !g_loaded) {
                WORD vk = ((NMTVKEYDOWN*)l)->wVKey;
                if (vk == VK_RETURN) ActivateStartItem(); else if (vk == VK_DELETE) RemoveStartRecent();
            }
        }
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(w);
        if (id == ID_VIEW && (HWND)l == g_view) {
            if (HIWORD(w) == CVN_CARET && g_loaded && !DecodedSelected()) {
                std::wstring note = CodeView_Note(g_view);
                int sel = Selected();
                if (!note.empty()) SetStatus(0, L"Line " + std::to_wstring(CodeView_CaretLineNo(g_view)) + L": " + note);
                else if (sel >= 0) SetStatus(0, g_doc.Get(sel).info);
            } else if (HIWORD(w) == CVN_WORDDBL) GoToDefinition(CodeView_WordAtCaret(g_view), false);
            return 0;
        }
        if (g_editing >= 0) {                      // menu commands that replace the editor ask first
            static const int leave[] = { IDM_MODE_AUTO, IDM_MODE_HEX, IDM_MODE_TEXT, IDM_MODE_XML, IDM_MODE_VBA, IDM_MODE_STRINGS,
                                         IDM_FLOW_OLE, IDM_FLOW_MACRO, IDM_NEXTVBA, IDM_EXPLAIN, IDM_EXTRACT, IDM_EXTRACT_TREE,
                                         IDM_EXTRACT_ALL, IDM_REPORT, IDM_EDITMACRO };
            for (int x : leave) if (x == id && !LeaveEdit()) return 0;
        }
        switch (id) {
        case IDM_ESCAPE:
            if (GetFocus() == g_find) { SetFocus(g_view); break; }
            if (g_flow || g_editing >= 0) break;
            if (MessageBoxW(h, L"Exit OleViewer?", L"OleViewer", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES) PostMessageW(h, WM_CLOSE, 0, 0);
            break;
        case IDM_OPEN: CmdOpen(); break;
        case IDM_RELOAD: if (g_loaded) OpenFile(g_doc.FileName()); break;
        case IDM_CLOSE: if (g_loaded && ConfirmUnsaved()) CloseDocument(); break;
        case IDM_EDITMACRO: EnterEdit(); break;
        case IDM_EDIT_APPLY: ApplyEdit(); break;
        case IDM_EDIT_CANCEL: CancelEdit(); break;
        case IDM_SAVEDOC: CmdSaveDoc(); break;
        case IDM_VIEW_CODE: if (g_flow) { ExitFlow(); if (g_loaded) ShowNode(); } break;
        case IDM_WRAP: g_set.wrapLines = !g_set.wrapLines; g_set.Save(); CheckMode(); CodeView_SetWrap(g_view, g_set.wrapLines); break;
        case IDM_TREE_EXPAND: case IDM_TREE_COLLAPSE: {
            UINT flag = id == IDM_TREE_EXPAND ? TVE_EXPAND : TVE_COLLAPSE;
            SendMessageW(g_tree, WM_SETREDRAW, FALSE, 0);
            std::vector<HTREEITEM> st{ TreeView_GetRoot(g_tree) };
            HTREEITEM keep = TreeView_GetSelection(g_tree);
            while (!st.empty()) {
                HTREEITEM it = st.back(); st.pop_back();
                for (; it; it = TreeView_GetNextSibling(g_tree, it))
                    if (HTREEITEM c = TreeView_GetChild(g_tree, it)) { st.push_back(c); TreeView_Expand(g_tree, it, flag); }
            }
            if (keep) TreeView_EnsureVisible(g_tree, keep);
            SendMessageW(g_tree, WM_SETREDRAW, TRUE, 0);
            InvalidateRect(g_tree, nullptr, TRUE);
            PostMessageW(h, WM_APP_TREELEFT, 0, 0);
            break;
        }
        case IDM_EXPLAIN: g_set.explainVba = !g_set.explainVba; CheckMode(); if (!g_flow) ShowNode(); break;
        case IDM_HIDEJUNK: case IDM_READABLE: {
            (id == IDM_HIDEJUNK ? g_set.hideJunk : g_set.readableNames) ^= true;
            g_set.Save();
            CheckMode();
            if (g_flow) break;
            size_t line = CodeView_CaretLineNo(g_view);
            ShowNode();
            if (line > 1) CodeView_GotoLine(g_view, line);
            if (id == IDM_HIDEJUNK && g_loaded)
                SetStatus(0, g_set.hideJunk ? std::to_wstring(g_an.deobf.junkLines) + L" junk line(s) hidden (line numbers stay the original ones)" : L"Junk lines shown (greyed out)");
            break;
        }
        case IDM_DECODED:
            if (!g_loaded) break;
            if (!g_decodedItem) { MessageBeep(MB_ICONASTERISK); SetStatus(0, L"No hidden commands were found in the macros"); break; }
            ExitFlow();
            TreeView_SelectItem(g_tree, g_decodedItem);
            TreeView_EnsureVisible(g_tree, g_decodedItem);
            SetFocus(g_view);
            break;
        case IDM_GOTODEF: GoToDefinition(CodeView_WordAtCaret(g_view), true); break;
        case IDM_DISCLAIMER: DialogBoxParamW(g_hi, MAKEINTRESOURCEW(IDD_DISCLAIMER), h, DisclaimerProc, 0); break;
        case IDM_SETTINGS: if (ShowSettingsDialog(g_hi, h)) ApplySettings(); break;
        case IDM_EXTRACT: if (g_loaded) CmdExtract(); break;
        case IDM_EXTRACT_TREE: CmdExtractTree(Selected()); break;
        case IDM_EXTRACT_ALL: if (g_loaded) CmdExtractTree(0); break;
        case IDM_EXIT: PostMessageW(h, WM_CLOSE, 0, 0); break;
        case IDM_COPY:
            if (GetFocus() == g_edit) SendMessageW(g_edit, WM_COPY, 0, 0);
            else if (GetFocus() == g_find) SendMessageW(g_find, WM_COPY, 0, 0); else CodeView_Copy(g_view);
            break;
        case IDM_COPYLINE: CodeView_CopyLines(g_view, false); break;
        case IDM_COPYALL: CodeView_CopyLines(g_view, true); break;
        case IDM_FINDSEL: {
            std::wstring s = CodeView_SelectedText(g_view);
            if (s.empty()) break;
            SetWindowTextW(g_find, s.c_str());
            Find(false);
            break;
        }
        case IDM_SELALL:
            if (GetFocus() == g_find) SendMessageW(g_find, EM_SETSEL, 0, -1); else CodeView_SelectAll(g_view);
            break;
        case IDM_COPYPATH: {
            int s = Selected();
            if (s < 0) break;
            std::wstring p = g_doc.Get(s).path;
            if (OpenClipboard(h)) {
                EmptyClipboard();
                HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (p.size() + 1) * 2);
                if (g) { memcpy(GlobalLock(g), p.c_str(), (p.size() + 1) * 2); GlobalUnlock(g); if (!SetClipboardData(CF_UNICODETEXT, g)) GlobalFree(g); }
                CloseClipboard();
            }
            break;
        }
        case IDM_FIND: SetFocus(g_find); SendMessageW(g_find, EM_SETSEL, 0, -1); break;
        case IDM_FINDNEXT: Find(false); break;
        case IDM_FINDPREV: Find(true); break;
        case IDM_NEXTVBA: {
            int s = Selected(), n = (int)g_doc.Nodes().size();
            for (int k = 1; g_loaded && k <= n; k++) {
                int i = (s + k) % n;
                if (g_doc.Get(i).kind != NK_VBA && g_doc.Get(i).kind != NK_XLM && g_doc.Get(i).kind != NK_ASM) continue;
                // locate tree item by walking (small trees): use TVM_GETNEXTITEM traversal
                std::vector<HTREEITEM> stack; stack.push_back(TreeView_GetRoot(g_tree));
                while (!stack.empty()) {
                    HTREEITEM it = stack.back(); stack.pop_back();
                    for (; it; it = TreeView_GetNextSibling(g_tree, it)) {
                        TVITEMW tv = { TVIF_PARAM }; tv.hItem = it; TreeView_GetItem(g_tree, &tv);
                        if ((int)tv.lParam == i) { TreeView_SelectItem(g_tree, it); TreeView_EnsureVisible(g_tree, it); stack.clear(); break; }
                        if (HTREEITEM c = TreeView_GetChild(g_tree, it)) stack.push_back(c);
                    }
                }
                break;
            }
            break;
        }
        case IDM_MODE_AUTO: case IDM_MODE_HEX: case IDM_MODE_TEXT: case IDM_MODE_XML: case IDM_MODE_VBA: case IDM_MODE_STRINGS:
            g_mode = (ViewHint)(id - IDM_MODE_AUTO); ExitFlow(); CheckMode(); ShowNode(); break;
        case IDM_ZOOMIN: if (g_flow) GraphView_Zoom(g_graph, 1); else CodeView_Zoom(g_view, 1); break;
        case IDM_ZOOMOUT: if (g_flow) GraphView_Zoom(g_graph, -1); else CodeView_Zoom(g_view, -1); break;
        case IDM_FIT: GraphView_Fit(g_graph); break;
        case IDM_FLOW_OLE: case IDM_FLOW_MACRO: {
            int which = id == IDM_FLOW_OLE ? 1 : 2;
            if (g_flow == which) ExitFlow(); else ShowFlow(which);
            break;
        }
        case IDM_REPORT: if (g_loaded) CmdReport(); break;
        case IDM_SAVEPNG: CmdSavePng(); break;
        case IDM_ZOOMRESET: if (g_flow) GraphView_Fit(g_graph); else CodeView_SetFontPt(g_view, g_set.fontPt); break;
        case IDM_ABOUT: DialogBoxW(g_hi, MAKEINTRESOURCEW(IDD_ABOUT), h, AboutProc); break;
        }
        return 0;
    }
    case WM_DESTROY: SaveWindowState(); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int RunGui(HINSTANCE hi, const wchar_t* file) {
    g_hi = hi;
    g_set.Load();
    INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_TREEVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES | ICC_LINK_CLASS };
    InitCommonControlsEx(&ic);
    CodeView_Register(hi);
    GraphView_Register(hi);
    if (!DisclaimerAccepted()) {                    // first run: the terms must be accepted once
        if (DialogBoxParamW(hi, MAKEINTRESOURCEW(IDD_DISCLAIMER), nullptr, DisclaimerProc, 1) != IDOK) return 0;
        SetDisclaimerAccepted();
    }
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = MainProc;
    wc.hInstance = hi;
    wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(IDI_APP));
    wc.hIconSm = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    if (!wc.hIcon) wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"OleViewerMain";
    RegisterClassExW(&wc);
    HDC sdc = GetDC(nullptr);
    int dpi = GetDeviceCaps(sdc, LOGPIXELSY);
    ReleaseDC(nullptr, sdc);
    HWND h = CreateWindowExW(WS_EX_ACCEPTFILES, wc.lpszClassName, L"OleViewer " OLEVIEW_VERSION, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                             MulDiv(1200, dpi, 96), MulDiv(760, dpi, 96), nullptr, BuildMenu(), hi, nullptr);
    STARTUPINFOW si = { sizeof(si) };
    GetStartupInfoW(&si);
    ShowMainWindow(h, (si.dwFlags & STARTF_USESHOWWINDOW) ? si.wShowWindow : SW_SHOWNORMAL);
    if (!(file && *file)) { BuildStartTree(); ShowWelcome(); }
    UpdateWindow(h);                               // paint the empty UI first ...
    if (file && *file) {                           // ... then parse the document from the message loop
        g_pendingFile = file;
        SetStatus(0, L"Loading...");
        PostMessageW(h, WM_APP_OPENFILE, 0, 0);
    }
    HACCEL acc = BuildAccel();
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (HandleAltDrag(msg)) continue;
        if (msg.hwnd != g_edit && TranslateAcceleratorW(h, acc, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
