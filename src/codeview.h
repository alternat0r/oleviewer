// codeview.h - virtual, owner-drawn, syntax-colored text/hex viewer control
#pragma once
#include <windows.h>
#include "render.h"

#define CV_CLASS L"OleViewerCodeView"
// Notifications sent to the parent as WM_COMMAND(MAKEWPARAM(id, code), hwnd).
#define CVN_CARET   0x4001          // caret moved (click, Find, GotoLine)
#define CVN_WORDDBL 0x4002          // a name was double-clicked

void CodeView_Register(HINSTANCE hi);
// Takes ownership of src (may be null). Resets scroll and selection.
void CodeView_SetSource(HWND hwnd, LineSource* src, bool lineNumbers);
void CodeView_Copy(HWND hwnd);                 // selection, or the whole view when nothing is selected
void CodeView_CopyLines(HWND hwnd, bool all);  // whole lines touched by the selection (or caret), or every line
bool CodeView_HasSelection(HWND hwnd);
std::wstring CodeView_SelectedText(HWND hwnd);
// Pressing on empty space (gutter, past the end of a line, below the text) moves the top-level window.
void CodeView_SetWindowDrag(HWND hwnd, bool on);
void CodeView_SelectAll(HWND hwnd);
// Case-insensitive search from the line after the caret (wraps). Returns false if not found.
bool CodeView_Find(HWND hwnd, const std::wstring& what, bool backwards);
void CodeView_SetWrap(HWND hwnd, bool on);      // wrap long lines at the window width (character wrap)
void CodeView_Zoom(HWND hwnd, int delta);   // +1 / -1 point
void CodeView_SetFontPt(HWND hwnd, int pt);
void CodeView_GotoLine(HWND hwnd, size_t line);   // 1-based; selects and scrolls it near the top
std::wstring CodeView_WordAtCaret(HWND hwnd);   // identifier at the caret / selection start, or ""
size_t CodeView_CaretLineNo(HWND hwnd);          // line number (as in the gutter) of the caret line
std::wstring CodeView_Note(HWND hwnd);           // explanation of the caret line, if any
void CodeView_Highlight(HWND hwnd, const std::wstring& word);   // highlight every occurrence ("" = none)
