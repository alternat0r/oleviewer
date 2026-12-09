// settings.h - user settings persisted in a portable INI file
#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct Settings {
    // Performance
    bool noWindowAnim = true;     // disable DWM open/close/minimize transitions -> window appears instantly
    bool noTreeAnim   = true;     // classic tree: no expando fades, hover tracking or animated h-scroll
    bool autoExpand   = true;     // expand the node tree when a document is opened
    // Window
    bool dragAnywhere = true;     // move the window from empty areas / status bar, Alt+drag elsewhere
    bool rememberPos  = true;     // restore position, size and splitter
    // Viewer
    int  fontPt       = 10;
    int  defaultMode  = 0;        // ViewHint
    bool explainVba   = true;     // append plain-English explanations to macro lines
    bool hideJunk     = false;    // hide macro lines the de-obfuscator found to do nothing
    bool wrapLines    = true;     // wrap long lines in the viewer instead of scrolling sideways
    bool readableNames = false;   // show random-looking macro names as Func01, var001, ...
    // Window state (only used when rememberPos)
    int  x = CW_USEDEFAULT, y = CW_USEDEFAULT, w = 0, h = 0, split = 0;
    bool maximized = false;
    std::vector<std::wstring> recent;   // recently opened files, newest first (max 10)

    void Load();
    void Save() const;
    static std::wstring IniPath();
};

extern Settings g_set;

// Shows the Settings dialog; returns true when the user pressed OK (g_set already updated + saved).
bool ShowSettingsDialog(HINSTANCE hi, HWND owner);
// Applies window-level preferences (DWM transitions) to a top-level window or dialog.
void ApplyWindowAnimation(HWND h);
// Dialog helper: makes empty dialog areas act as a caption when dragAnywhere is on.
bool DialogDragHitTest(HWND d, UINT m, LPARAM l);
