// codeview.h - virtual, owner-drawn, syntax-colored text/hex viewer control
#pragma once
#include <windows.h>
#include "render.h"

#define CV_CLASS L"OleViewerCodeView"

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
void CodeView_Zoom(HWND hwnd, int delta);   // +1 / -1 point
void CodeView_SetFontPt(HWND hwnd, int pt);
void CodeView_GotoLine(HWND hwnd, size_t line);   // 1-based; selects and scrolls it near the top
