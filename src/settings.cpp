// settings.cpp - INI persistence + Settings dialog
#include "settings.h"
#include "resource.h"
#include "setup.h"
#include <commctrl.h>
#include <dwmapi.h>
#include <windowsx.h>

Settings g_set;

std::wstring Settings::IniPath() { return AppIniPath(); }

static const wchar_t* S = L"Settings";
static const wchar_t* W = L"Window";

static int GetInt(const wchar_t* sec, const wchar_t* key, int def, const std::wstring& ini) {
    return (int)GetPrivateProfileIntW(sec, key, def, ini.c_str());
}
static void PutInt(const wchar_t* sec, const wchar_t* key, int v, const std::wstring& ini) {
    wchar_t b[16]; wsprintfW(b, L"%d", v);
    WritePrivateProfileStringW(sec, key, b, ini.c_str());
}

void Settings::Load() {
    std::wstring ini = IniPath();
    if (GetFileAttributesW(ini.c_str()) == INVALID_FILE_ATTRIBUTES) return;   // keep defaults
    noWindowAnim = GetInt(S, L"NoWindowAnimation", noWindowAnim, ini) != 0;
    noTreeAnim   = GetInt(S, L"NoTreeAnimation", noTreeAnim, ini) != 0;
    wrapLines    = GetInt(S, L"WrapLines", wrapLines, ini) != 0;
    autoExpand   = GetInt(S, L"AutoExpandTree", autoExpand, ini) != 0;
    dragAnywhere = GetInt(S, L"DragAnywhere", dragAnywhere, ini) != 0;
    rememberPos  = GetInt(S, L"RememberWindow", rememberPos, ini) != 0;
    fontPt       = GetInt(S, L"FontSize", fontPt, ini);
    defaultMode  = GetInt(S, L"DefaultView", defaultMode, ini);
    explainVba   = GetInt(S, L"ExplainMacros", explainVba, ini) != 0;
    hideJunk     = GetInt(S, L"HideJunkLines", hideJunk, ini) != 0;
    readableNames = GetInt(S, L"ReadableNames", readableNames, ini) != 0;
    recent.clear();
    for (int i = 0; i < 10; i++) {
        wchar_t key[16], b[MAX_PATH * 2];
        wsprintfW(key, L"File%d", i);
        GetPrivateProfileStringW(L"Recent", key, L"", b, MAX_PATH * 2, ini.c_str());
        if (*b) recent.push_back(b);
    }
    if (fontPt < 6 || fontPt > 36) fontPt = 10;
    if (defaultMode < 0 || defaultMode > 5) defaultMode = 0;
    if (rememberPos) {
        // GetPrivateProfileInt is unsigned; negative coordinates (left monitor) are stored as text.
        wchar_t b[32];
        GetPrivateProfileStringW(W, L"X", L"", b, 32, ini.c_str()); if (*b) x = _wtoi(b);
        GetPrivateProfileStringW(W, L"Y", L"", b, 32, ini.c_str()); if (*b) y = _wtoi(b);
        w = GetInt(W, L"Width", 0, ini);
        h = GetInt(W, L"Height", 0, ini);
        split = GetInt(W, L"Splitter", 0, ini);
        maximized = GetInt(W, L"Maximized", 0, ini) != 0;
    }
}

void Settings::Save() const {
    std::wstring ini = IniPath();
    PutInt(S, L"NoWindowAnimation", noWindowAnim, ini);
    PutInt(S, L"NoTreeAnimation", noTreeAnim, ini);
    PutInt(S, L"WrapLines", wrapLines, ini);
    PutInt(S, L"AutoExpandTree", autoExpand, ini);
    PutInt(S, L"DragAnywhere", dragAnywhere, ini);
    PutInt(S, L"RememberWindow", rememberPos, ini);
    PutInt(S, L"FontSize", fontPt, ini);
    PutInt(S, L"DefaultView", defaultMode, ini);
    PutInt(S, L"ExplainMacros", explainVba, ini);
    PutInt(S, L"HideJunkLines", hideJunk, ini);
    PutInt(S, L"ReadableNames", readableNames, ini);
    for (int i = 0; i < 10; i++) {
        wchar_t key[16];
        wsprintfW(key, L"File%d", i);
        WritePrivateProfileStringW(L"Recent", key, i < (int)recent.size() ? recent[i].c_str() : nullptr, ini.c_str());
    }
    if (rememberPos && w > 0 && h > 0) {
        PutInt(W, L"X", x, ini); PutInt(W, L"Y", y, ini);
        PutInt(W, L"Width", w, ini); PutInt(W, L"Height", h, ini);
        PutInt(W, L"Splitter", split, ini); PutInt(W, L"Maximized", maximized, ini);
    }
}

void ApplyWindowAnimation(HWND h) {
    BOOL off = g_set.noWindowAnim;
    DwmSetWindowAttribute(h, DWMWA_TRANSITIONS_FORCEDISABLED, &off, sizeof(off));
}

bool DialogDragHitTest(HWND d, UINT m, LPARAM l) {
    if (m != WM_NCHITTEST || !g_set.dragAnywhere) return false;
    POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
    ScreenToClient(d, &p);
    RECT rc; GetClientRect(d, &rc);
    if (!PtInRect(&rc, p)) return false;
    SetWindowLongPtrW(d, DWLP_MSGRESULT, HTCAPTION);   // statics are transparent, so this covers labels too
    return true;
}

// ------------------------------------------------------------------ dialog
static void Fill(HWND d, const Settings& s) {
    CheckDlgButton(d, IDC_SET_NOWINANIM, s.noWindowAnim);
    CheckDlgButton(d, IDC_SET_NOTREEANIM, s.noTreeAnim);
    CheckDlgButton(d, IDC_SET_AUTOEXPAND, s.autoExpand);
    CheckDlgButton(d, IDC_SET_DRAG, s.dragAnywhere);
    CheckDlgButton(d, IDC_SET_REMEMBER, s.rememberPos);
    SendDlgItemMessageW(d, IDC_SET_FONTSPIN, UDM_SETPOS32, 0, s.fontPt);
    SendDlgItemMessageW(d, IDC_SET_MODE, CB_SETCURSEL, s.defaultMode, 0);
}

static INT_PTR CALLBACK SettingsProc(HWND d, UINT m, WPARAM w, LPARAM l) {
    if (DialogDragHitTest(d, m, l)) return TRUE;
    switch (m) {
    case WM_INITDIALOG: {
        ApplyWindowAnimation(d);
        SendDlgItemMessageW(d, IDC_SET_FONTSPIN, UDM_SETRANGE32, 6, 36);
        static const wchar_t* modes[] = { L"Auto detect", L"Hex dump", L"Text", L"XML", L"VBA / Basic", L"Strings" };
        for (auto s : modes) SendDlgItemMessageW(d, IDC_SET_MODE, CB_ADDSTRING, 0, (LPARAM)s);
        Fill(d, g_set);
        SetDlgItemTextW(d, IDC_SET_PATH, (L"Saved to: " + Settings::IniPath()).c_str());
        return TRUE;
    }
    case WM_COMMAND:
        switch (LOWORD(w)) {
        case IDC_SET_DEFAULTS: { Settings def; Fill(d, def); return TRUE; }
        case IDOK: {
            g_set.noWindowAnim = IsDlgButtonChecked(d, IDC_SET_NOWINANIM) == BST_CHECKED;
            g_set.noTreeAnim   = IsDlgButtonChecked(d, IDC_SET_NOTREEANIM) == BST_CHECKED;
            g_set.autoExpand   = IsDlgButtonChecked(d, IDC_SET_AUTOEXPAND) == BST_CHECKED;
            g_set.dragAnywhere = IsDlgButtonChecked(d, IDC_SET_DRAG) == BST_CHECKED;
            g_set.rememberPos  = IsDlgButtonChecked(d, IDC_SET_REMEMBER) == BST_CHECKED;
            BOOL ok;
            int pt = (int)SendDlgItemMessageW(d, IDC_SET_FONTSPIN, UDM_GETPOS32, 0, (LPARAM)&ok);
            if (!ok) pt = g_set.fontPt;
            g_set.fontPt = pt < 6 ? 6 : pt > 36 ? 36 : pt;
            int mode = (int)SendDlgItemMessageW(d, IDC_SET_MODE, CB_GETCURSEL, 0, 0);
            g_set.defaultMode = mode < 0 ? 0 : mode;
            g_set.Save();
            EndDialog(d, IDOK);
            return TRUE;
        }
        case IDCANCEL: EndDialog(d, IDCANCEL); return TRUE;
        }
        break;
    }
    return FALSE;
}

bool ShowSettingsDialog(HINSTANCE hi, HWND owner) {
    return DialogBoxW(hi, MAKEINTRESOURCEW(IDD_SETTINGS), owner, SettingsProc) == IDOK;
}
