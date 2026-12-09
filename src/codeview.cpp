// codeview.cpp - owner-drawn viewer: only visible lines are generated and painted
#include "codeview.h"
#include <algorithm>
#include <vector>
#include <windowsx.h>
#include <memory>
#include <vector>
#include <cwctype>

static const COLORREF kPal[C_COUNT] = {
    RGB(0xD4,0xD4,0xD4), RGB(0x56,0x9C,0xD6), RGB(0xCE,0x91,0x78), RGB(0x6A,0x99,0x55),
    RGB(0xB5,0xCE,0xA8), RGB(0x56,0x9C,0xD6), RGB(0x9C,0xDC,0xFE), RGB(0x80,0x80,0x80),
    RGB(0x4E,0xC9,0xB0), RGB(0xD4,0xD4,0xD4), RGB(0x5A,0x5A,0x5A), RGB(0xD7,0xBA,0x7D),
    RGB(0xCE,0x91,0x78), RGB(0x6A,0x6A,0x6A), RGB(0xF4,0x47,0x47), RGB(0xC5,0x86,0xC0) };
static const COLORREF kBg = RGB(0x1E,0x1E,0x1E), kGutterBg = RGB(0x25,0x25,0x26), kGutterFg = RGB(0x85,0x85,0x85);
static const COLORREF kSel = RGB(0x26,0x4F,0x78), kFind = RGB(0x8A,0x6B,0x00), kHi = RGB(0x3F,0x42,0x5A);

struct Pos { size_t line = 0, col = 0; };
static bool operator<(const Pos& a, const Pos& b) { return a.line < b.line || (a.line == b.line && a.col < b.col); }
static bool operator==(const Pos& a, const Pos& b) { return a.line == b.line && a.col == b.col; }

struct CV {
    std::unique_ptr<LineSource> src;
    bool numbers = false;
    HFONT font = nullptr, fontBold = nullptr;
    int pt = 10, cw = 8, ch = 16;
    size_t top = 0, left = 0;           // first visible line / column
    Pos anchor, caret;                  // character selection; empty when anchor == caret
    bool dragging = false, winDrag = true;
    size_t findLine = (size_t)-1, findCol = 0, findLen = 0;
    int wheelAcc = 0;
    bool wrap = false;                  // wrap long lines; then 'top' counts display rows and 'left' stays 0
    std::vector<size_t> rowFirst;       // wrap: first display row of every line (+ the total at the end)
    size_t rowCols = 0;                 // width the table was built for (0 = stale)
    std::wstring hi;                    // clicked name, highlighted everywhere (case-insensitive, whole words)
};

static CV* Get(HWND h) { return (CV*)GetWindowLongPtrW(h, GWLP_USERDATA); }
static size_t Lines(CV* cv) { return cv->src ? cv->src->Count() : 0; }

static const size_t kMaxWrapLines = 400000;
static bool Wrapping(CV* cv) { return cv->wrap && cv->src && Lines(cv) <= kMaxWrapLines && cv->rowCols > 0 && cv->rowFirst.size() == Lines(cv) + 1; }
static size_t TotalRows(CV* cv) { return Wrapping(cv) ? cv->rowFirst.back() : Lines(cv); }
// display row -> line and the first column shown on that row
static void RowToLine(CV* cv, size_t row, size_t& line, size_t& col0) {
    if (!Wrapping(cv)) { line = row; col0 = cv->left; return; }
    size_t n = Lines(cv);
    line = (size_t)(std::upper_bound(cv->rowFirst.begin(), cv->rowFirst.begin() + n, row) - cv->rowFirst.begin());
    line = line ? line - 1 : 0;
    if (line >= n) line = n ? n - 1 : 0;
    size_t seg = row >= cv->rowFirst[line] ? row - cv->rowFirst[line] : 0;
    col0 = seg * cv->rowCols;
}
static size_t LineToRow(CV* cv, size_t line, size_t col = 0) {
    if (!Wrapping(cv)) return line;
    if (line >= Lines(cv)) return cv->rowFirst.back();
    size_t r = cv->rowFirst[line] + col / cv->rowCols;
    return r < cv->rowFirst[line + 1] ? r : cv->rowFirst[line + 1] - 1;
}

static bool HasSel(CV* cv) { return !(cv->anchor == cv->caret); }
static void SelRange(CV* cv, Pos& a, Pos& b) {
    if (cv->caret < cv->anchor) { a = cv->caret; b = cv->anchor; } else { a = cv->anchor; b = cv->caret; }
}

static int GutterChars(CV* cv) {
    if (!cv->numbers) return 0;
    size_t n = Lines(cv) ? cv->src->LineNo(Lines(cv) - 1) : 0; int d = 1;
    while (n >= 10) { n /= 10; d++; }
    return (d < 4 ? 4 : d) + 2;
}

static void MakeFont(HWND h, CV* cv) {
    if (cv->font) DeleteObject(cv->font);
    if (cv->fontBold) DeleteObject(cv->fontBold);
    HDC dc = GetDC(h);
    int px = -MulDiv(cv->pt, GetDeviceCaps(dc, LOGPIXELSY), 72);
    cv->font = CreateFontW(px, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    cv->fontBold = CreateFontW(px, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    HGDIOBJ old = SelectObject(dc, cv->font);
    TEXTMETRICW tm; GetTextMetricsW(dc, &tm);
    cv->cw = tm.tmAveCharWidth; cv->ch = tm.tmHeight;
    SelectObject(dc, old);
    ReleaseDC(h, dc);
}

static void PageSize(HWND h, CV* cv, size_t& rows, size_t& cols) {
    RECT r; GetClientRect(h, &r);
    rows = (size_t)((r.bottom > 0 ? r.bottom : 0) / cv->ch);
    int w = r.right - GutterChars(cv) * cv->cw;
    cols = (size_t)((w > 0 ? w : 0) / cv->cw);
}

static void UpdateScroll(HWND h, CV* cv) {
    size_t rows, cols; PageSize(h, cv, rows, cols);
    if (cv->wrap && cv->src && Lines(cv) <= kMaxWrapLines && cols > 0) {
        if (cv->rowCols != cols || cv->rowFirst.size() != Lines(cv) + 1) {          // (re)build the line -> row table
            size_t oldLine = 0, oc;
            if (cv->rowCols) RowToLine(cv, cv->top, oldLine, oc); else oldLine = cv->top;
            size_t nl = Lines(cv);
            cv->rowFirst.assign(nl + 1, 0);
            Line ln; size_t acc = 0;
            for (size_t i = 0; i < nl; i++) {
                cv->rowFirst[i] = acc;
                cv->src->Get(i, ln);
                size_t len = ln.text.size();
                acc += len ? (len + cols - 1) / cols : 1;
            }
            cv->rowFirst[nl] = acc;
            cv->rowCols = cols;
            cv->top = oldLine < nl ? cv->rowFirst[oldLine] : 0;
        }
    } else if (cv->rowCols) { size_t oldLine, oc; RowToLine(cv, cv->top, oldLine, oc); cv->rowCols = 0; cv->rowFirst.clear(); cv->top = oldLine; }
    bool wr = Wrapping(cv);
    size_t n = TotalRows(cv), w = (cv->src && !wr) ? cv->src->MaxWidth() + 1 : 0;
    if (n <= rows) cv->top = 0; else if (cv->top > n - rows) cv->top = n - rows;
    if (w <= cols) cv->left = 0; else if (cv->left > w - cols) cv->left = w - cols;
    // Scroll positions are ints; scale for > 2^31 lines is unnecessary for this tool.
    SCROLLINFO si = { sizeof(si), SIF_ALL | SIF_DISABLENOSCROLL, 0, (int)(n ? n - 1 : 0), (UINT)rows, (int)cv->top };
    SetScrollInfo(h, SB_VERT, &si, TRUE);
    SCROLLINFO sh = { sizeof(sh), SIF_ALL, 0, (int)(w ? w - 1 : 0), (UINT)cols, (int)cv->left };
    SetScrollInfo(h, SB_HORZ, &sh, TRUE);
}

static void ScrollTo(HWND h, CV* cv, long long top, long long left) {
    cv->top = top < 0 ? 0 : (size_t)top;
    cv->left = left < 0 ? 0 : (size_t)left;
    UpdateScroll(h, cv);
    InvalidateRect(h, nullptr, FALSE);
}

static void EnsureVisible(HWND h, CV* cv, size_t line) {
    size_t rows, cols; PageSize(h, cv, rows, cols);
    long long t = (long long)cv->top;
    size_t rowNo = line;
    if (Wrapping(cv)) rowNo = LineToRow(cv, line, cv->findLine == line ? cv->findCol : 0);
    if (rowNo < cv->top) t = (long long)rowNo;
    else if (rows && rowNo >= cv->top + rows) t = (long long)(rowNo - rows + 1);
    long long l = (long long)cv->left;
    if (!Wrapping(cv) && cv->findLine == line && cols) {
        if (cv->findCol < cv->left) l = (long long)cv->findCol;
        else if (cv->findCol + cv->findLen > cv->left + cols) l = (long long)(cv->findCol + cv->findLen) - (long long)cols + 1;
    }
    ScrollTo(h, cv, t, l);
}

static bool IsWord(wchar_t c) { return iswalnum(c) || c == L'_'; }

static void Notify(HWND h, int code) {
    SendMessageW(GetParent(h), WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(h), code), (LPARAM)h);
}

// The identifier under a position, or "" (strings, comments and numbers are not names).
static std::wstring WordAt(CV* cv, Pos p) {
    if (!cv->src || p.line >= Lines(cv)) return L"";
    Line ln; cv->src->Get(p.line, ln);
    size_t len = ln.text.size(), c = p.col;
    if (c >= len || !IsWord(ln.text[c])) { if (c && c - 1 < len && IsWord(ln.text[c - 1])) c--; else return L""; }
    for (auto& sp : ln.spans)
        if (c >= sp.start && c < (size_t)sp.start + sp.len && (sp.color == C_STRING || sp.color == C_COMMENT || sp.color == C_NUMBER)) return L"";
    size_t a = c, b = c;
    while (a && IsWord(ln.text[a - 1])) a--;
    while (b < len && IsWord(ln.text[b])) b++;
    if (iswdigit(ln.text[a])) return L"";
    return ln.text.substr(a, b - a);
}

static void Paint(HWND h, CV* cv) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(h, &ps);
    RECT rc; GetClientRect(h, &rc);
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right ? rc.right : 1, rc.bottom ? rc.bottom : 1);
    HGDIOBJ ob = SelectObject(mem, bmp);
    HBRUSH bg = CreateSolidBrush(kBg);
    FillRect(mem, &rc, bg);
    DeleteObject(bg);
    SelectObject(mem, cv->font);
    SetBkMode(mem, TRANSPARENT);

    int gw = GutterChars(cv) * cv->cw;
    if (gw) { RECT g = { 0, 0, gw - cv->cw / 2, rc.bottom }; HBRUSH b = CreateSolidBrush(kGutterBg); FillRect(mem, &g, b); DeleteObject(b); }

    size_t n = Lines(cv), rows, cols, nrows = TotalRows(cv);
    bool wrapped = Wrapping(cv);
    PageSize(h, cv, rows, cols);
    Pos s0, s1; SelRange(cv, s0, s1);
    bool sel = HasSel(cv);
    Line ln;
    std::vector<uint8_t> colr;
    HRGN clip = CreateRectRgn(gw, 0, rc.right, rc.bottom);
    HBRUSH selBr = CreateSolidBrush(kSel), findBr = CreateSolidBrush(kFind), hiBr = CreateSolidBrush(kHi);
    for (int y = 0; cv->top + (size_t)(y / cv->ch) < nrows && y < rc.bottom; y += cv->ch) {
        size_t i, left;
        RowToLine(cv, cv->top + y / cv->ch, i, left);
        if (gw && (!wrapped || left == 0)) {
            wchar_t num[24]; int k = wsprintfW(num, L"%Iu", cv->src->LineNo(i));
            SelectClipRgn(mem, nullptr);
            SetTextColor(mem, kGutterFg);
            SetTextAlign(mem, TA_RIGHT);
            TextOutW(mem, gw - cv->cw * 3 / 2, y, num, k);
            SetTextAlign(mem, TA_LEFT);
        }
        SelectClipRgn(mem, clip);
        cv->src->Get(i, ln);
        size_t len = ln.text.size();
        // backgrounds first: selection (the line break shows as one extra cell), then the find match
        auto cellRect = [&](size_t a, size_t b) {
            long long x0 = (long long)a - (long long)left, x1 = (long long)b - (long long)left;
            if (x0 < -1) x0 = -1;
            if (x1 > (long long)cols + 2) x1 = (long long)cols + 2;
            RECT r = { gw + (int)x0 * cv->cw, y, gw + (int)x1 * cv->cw, y + cv->ch };
            return r;
        };
        if (!cv->hi.empty() && len >= cv->hi.size()) {            // every occurrence of the clicked name
            const std::wstring& w = cv->hi;
            for (size_t p = 0; p + w.size() <= len; p++) {
                if (_wcsnicmp(ln.text.c_str() + p, w.c_str(), w.size()) || (p && IsWord(ln.text[p - 1])) ||
                    (p + w.size() < len && IsWord(ln.text[p + w.size()]))) continue;
                RECT r = cellRect(p, p + w.size()); FillRect(mem, &r, hiBr);
                p += w.size() - 1;
            }
        }
        if (sel && i >= s0.line && i <= s1.line) {
            size_t a = i == s0.line ? s0.col : 0, b = i == s1.line ? s1.col : len + 1;
            if (b > a) { RECT r = cellRect(a, b); FillRect(mem, &r, selBr); }
        }
        if (i == cv->findLine && cv->findLen) { RECT r = cellRect(cv->findCol, cv->findCol + cv->findLen); FillRect(mem, &r, findBr); }
        // text, drawn once in runs of the same color (no overdraw, so ClearType edges stay clean)
        if (len > left) {
            size_t end = left + cols + (wrapped ? 0 : 2);
            if (end > len) end = len;
            colr.assign(end - left, (uint8_t)C_TEXT);
            for (auto& sp : ln.spans) {
                size_t a = sp.start < left ? left : sp.start, b = (size_t)sp.start + sp.len;
                if (b > end) b = end;
                for (size_t k = a; k < b; k++) colr[k - left] = (uint8_t)sp.color;
            }
            for (size_t k = left; k < end;) {
                size_t j = k;
                uint8_t c = colr[k - left];
                while (j < end && colr[j - left] == c) j++;
                SetTextColor(mem, kPal[c]);
                SelectObject(mem, c == C_ALERT ? cv->fontBold : cv->font);
                TextOutW(mem, gw + (int)(k - left) * cv->cw, y, ln.text.c_str() + k, (int)(j - k));
                k = j;
            }
            SelectObject(mem, cv->font);
        }
    }
    DeleteObject(selBr); DeleteObject(findBr); DeleteObject(hiBr);
    SelectClipRgn(mem, nullptr);
    DeleteObject(clip);
    if (!n) {
        SetTextColor(mem, kPal[C_DIM]);
        const wchar_t* msg = L"Open a document (Ctrl+O) or drop a file here.";
        TextOutW(mem, gw + cv->cw, cv->ch / 2, msg, lstrlenW(msg));
    }
    BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, ob);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(h, &ps);
}

// Character position under a client point. 'empty' is set when the point is not over text:
// the line-number gutter, below the last line, or right of a line's last visible character.
static Pos HitTest(CV* cv, int x, int y, bool* empty = nullptr) {
    Pos p;
    size_t n = Lines(cv);
    if (empty) *empty = true;
    if (!n) return p;
    long long l = (long long)cv->top + (y < 0 ? -1 : y / cv->ch);
    size_t nrows = TotalRows(cv);
    bool below = l >= (long long)nrows;
    if (l < 0) l = 0;
    if ((size_t)l >= nrows) l = (long long)nrows - 1;
    size_t left0;
    RowToLine(cv, (size_t)l, p.line, left0);
    Line ln; cv->src->Get(p.line, ln);
    size_t len = ln.text.size(), used = len;
    while (used && ln.text[used - 1] == L' ') used--;
    int gw = GutterChars(cv) * cv->cw, rel = x - gw;
    long long c = (long long)left0 + (rel < 0 ? 0 : (rel + cv->cw / 2) / cv->cw);
    p.col = c > (long long)len ? len : (size_t)c;
    if (empty) {
        long long cell = (long long)left0 + (rel < 0 ? -1 : rel / cv->cw);
        *empty = below || x < gw - cv->cw / 2 || cell >= (long long)used;
    }
    if (below) p.col = len;
    return p;
}


static void SetClipText(HWND h, const std::wstring& s) {
    if (!OpenClipboard(h)) return;
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (s.size() + 1) * sizeof(wchar_t));
    if (g) {
        memcpy(GlobalLock(g), s.c_str(), (s.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(g);
        if (!SetClipboardData(CF_UNICODETEXT, g)) GlobalFree(g);
    }
    CloseClipboard();
}

static LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    CV* cv = Get(h);
    switch (m) {
    case WM_NCCREATE:
        cv = new CV;
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)cv);
        break;
    case WM_CREATE: MakeFont(h, cv); UpdateScroll(h, cv); return 0;
    case WM_NCDESTROY:
        if (cv) { DeleteObject(cv->font); DeleteObject(cv->fontBold); delete cv; SetWindowLongPtrW(h, GWLP_USERDATA, 0); }
        break;
    case WM_SIZE: UpdateScroll(h, cv); InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: Paint(h, cv); return 0;
    case WM_GETDLGCODE: return DLGC_WANTARROWS;
    case WM_VSCROLL: case WM_HSCROLL: {
        int bar = m == WM_VSCROLL ? SB_VERT : SB_HORZ;
        SCROLLINFO si = { sizeof(si), SIF_ALL };
        GetScrollInfo(h, bar, &si);
        long long p = si.nPos;
        switch (LOWORD(w)) {
        case SB_LINEUP: p -= bar == SB_VERT ? 1 : 4; break;
        case SB_LINEDOWN: p += bar == SB_VERT ? 1 : 4; break;
        case SB_PAGEUP: p -= si.nPage; break;
        case SB_PAGEDOWN: p += si.nPage; break;
        case SB_THUMBTRACK: case SB_THUMBPOSITION: p = si.nTrackPos; break;
        case SB_TOP: p = 0; break;
        case SB_BOTTOM: p = si.nMax; break;
        }
        if (bar == SB_VERT) ScrollTo(h, cv, p, (long long)cv->left); else ScrollTo(h, cv, (long long)cv->top, p);
        return 0;
    }
    case WM_MOUSEWHEEL: case WM_MOUSEHWHEEL: {
        if (m == WM_MOUSEWHEEL && (GET_KEYSTATE_WPARAM(w) & MK_CONTROL)) { CodeView_Zoom(h, GET_WHEEL_DELTA_WPARAM(w) > 0 ? 1 : -1); return 0; }
        cv->wheelAcc += GET_WHEEL_DELTA_WPARAM(w);
        int steps = cv->wheelAcc / WHEEL_DELTA;
        cv->wheelAcc -= steps * WHEEL_DELTA;
        if (m == WM_MOUSEHWHEEL || (GET_KEYSTATE_WPARAM(w) & MK_SHIFT))
            ScrollTo(h, cv, (long long)cv->top, (long long)cv->left + (m == WM_MOUSEHWHEEL ? steps : -steps) * 6);
        else ScrollTo(h, cv, (long long)cv->top - steps * 3, (long long)cv->left);
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(l) == HTCLIENT) {
            POINT p; GetCursorPos(&p); ScreenToClient(h, &p);
            bool empty; HitTest(cv, p.x, p.y, &empty);
            SetCursor(LoadCursor(nullptr, empty && !cv->dragging ? IDC_ARROW : IDC_IBEAM));
            return TRUE;
        }
        break;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: {
        SetFocus(h);
        if (!Lines(cv)) return 0;
        bool empty;
        Pos p = HitTest(cv, GET_X_LPARAM(l), GET_Y_LPARAM(l), &empty);
        if (empty && !(w & MK_SHIFT)) {
            cv->anchor = cv->caret = p;
            cv->hi.clear();
            InvalidateRect(h, nullptr, FALSE);
            Notify(h, CVN_CARET);
            HWND top = GetAncestor(h, GA_ROOT);
            if (cv->winDrag && !IsZoomed(top)) {       // empty space moves the window, like a title bar
                POINT s; GetCursorPos(&s);
                SendMessageW(top, WM_NCLBUTTONDOWN, HTCAPTION, MAKELPARAM(s.x, s.y));
            }
            return 0;
        }
        if (m == WM_LBUTTONDBLCLK) {                   // select a word, or a whole string without its quotes
            Line ln; cv->src->Get(p.line, ln);
            size_t len = ln.text.size(), c = p.col < len ? p.col : (len ? len - 1 : 0), a = c, b = c;
            bool done = false;
            for (auto& sp : ln.spans)
                if (sp.color == C_STRING && c >= sp.start && c < (size_t)sp.start + sp.len) {
                    a = sp.start; b = (size_t)sp.start + sp.len;
                    if (b - a >= 2 && (ln.text[a] == L'"' || ln.text[a] == L'\'') && ln.text[b - 1] == ln.text[a]) { a++; b--; }
                    done = true; break;
                }
            if (!done && len) {
                if (IsWord(ln.text[c])) { while (a && IsWord(ln.text[a - 1])) a--; while (b < len && IsWord(ln.text[b])) b++; }
                else b = c + 1;
            }
            cv->anchor = { p.line, a }; cv->caret = { p.line, b };
            InvalidateRect(h, nullptr, FALSE);
            if (!WordAt(cv, p).empty()) Notify(h, CVN_WORDDBL);
            return 0;
        }
        if (!(w & MK_SHIFT)) cv->hi = WordAt(cv, p);
        if (!(w & MK_SHIFT)) cv->anchor = p;
        cv->caret = p; cv->dragging = true;
        SetCapture(h);
        InvalidateRect(h, nullptr, FALSE);
        Notify(h, CVN_CARET);
        return 0;
    }
    case WM_MOUSEMOVE:
        if (cv->dragging) {
            int x = GET_X_LPARAM(l), y = GET_Y_LPARAM(l);
            RECT r; GetClientRect(h, &r);
            int gw = GutterChars(cv) * cv->cw;
            long long t = (long long)cv->top, lf = (long long)cv->left;
            if (y < 0) t--; else if (y > r.bottom) t++;
            if (x < gw) lf -= 2; else if (x > r.right) lf += 2;
            if (t != (long long)cv->top || lf != (long long)cv->left) ScrollTo(h, cv, t, lf);
            cv->caret = HitTest(cv, x, y);
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONUP: if (cv->dragging) { cv->dragging = false; ReleaseCapture(); } return 0;
    case WM_RBUTTONDOWN: {                             // right-click outside the selection moves the caret there
        SetFocus(h);
        Pos p = HitTest(cv, GET_X_LPARAM(l), GET_Y_LPARAM(l));
        Pos a, b; SelRange(cv, a, b);
        if (!HasSel(cv) || p < a || b < p) { cv->anchor = cv->caret = p; InvalidateRect(h, nullptr, FALSE); Notify(h, CVN_CARET); }
        return 0;
    }
    case WM_KEYDOWN: {
        size_t rows, cols; PageSize(h, cv, rows, cols);
        long long t = (long long)cv->top, lf = (long long)cv->left;
        bool ctrl = GetKeyState(VK_CONTROL) < 0;
        switch (w) {
        case VK_UP: t--; break;
        case VK_DOWN: t++; break;
        case VK_PRIOR: t -= rows; break;
        case VK_NEXT: t += rows; break;
        case VK_HOME: if (ctrl) t = 0; lf = 0; break;
        case VK_END: if (ctrl) t = 1LL << 40; else lf = 1LL << 40; break;
        case VK_LEFT: lf -= 4; break;
        case VK_RIGHT: lf += 4; break;
        case VK_ESCAPE: cv->anchor = cv->caret; cv->findLen = 0; cv->hi.clear(); InvalidateRect(h, nullptr, FALSE); return 0;
        default: return DefWindowProcW(h, m, w, l);
        }
        ScrollTo(h, cv, t, lf);
        return 0;
    }
    }
    return DefWindowProcW(h, m, w, l);
}

void CodeView_Register(HINSTANCE hi) {
    WNDCLASSW wc = {};
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = Proc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_IBEAM);
    wc.lpszClassName = CV_CLASS;
    RegisterClassW(&wc);
}

void CodeView_SetSource(HWND h, LineSource* src, bool numbers) {
    CV* cv = Get(h);
    cv->src.reset(src);
    cv->numbers = numbers;
    cv->top = cv->left = 0;
    cv->rowCols = 0; cv->rowFirst.clear();
    cv->anchor = cv->caret = Pos();
    cv->findLine = (size_t)-1; cv->findLen = 0;
    cv->hi.clear();
    UpdateScroll(h, cv);
    InvalidateRect(h, nullptr, FALSE);
}

void CodeView_SelectAll(HWND h) {
    CV* cv = Get(h);
    size_t n = Lines(cv);
    if (!n) return;
    Line ln; cv->src->Get(n - 1, ln);
    cv->anchor = Pos(); cv->caret = { n - 1, ln.text.size() };
    InvalidateRect(h, nullptr, FALSE);
}

bool CodeView_HasSelection(HWND h) { return HasSel(Get(h)); }

std::wstring CodeView_SelectedText(HWND h) {
    CV* cv = Get(h);
    std::wstring s;
    if (!HasSel(cv) || !Lines(cv)) return s;
    Pos a, b; SelRange(cv, a, b);
    Line ln;
    for (size_t i = a.line; i <= b.line && i < Lines(cv); i++) {
        cv->src->Get(i, ln);
        size_t len = ln.text.size(), x = i == a.line ? a.col : 0, y = i == b.line ? b.col : len;
        if (x > len) x = len;
        if (y > len) y = len;
        if (y > x) s.append(ln.text, x, y - x);
        if (i != b.line) s += L"\r\n";
    }
    return s;
}

void CodeView_Copy(HWND h) {
    CV* cv = Get(h);
    if (!Lines(cv)) return;
    if (HasSel(cv)) { SetClipText(h, CodeView_SelectedText(h)); return; }
    CodeView_CopyLines(h, true);
}

void CodeView_CopyLines(HWND h, bool all) {
    CV* cv = Get(h);
    size_t n = Lines(cv);
    if (!n) return;
    Pos a, b; SelRange(cv, a, b);
    size_t from = all ? 0 : a.line, to = all ? n - 1 : b.line;
    if (!all && HasSel(cv) && b.col == 0 && b.line > a.line) to--;     // selection ending at a line start
    std::wstring s;
    Line ln;
    for (size_t i = from; i <= to && i < n; i++) { cv->src->Get(i, ln); s += ln.text; s += L"\r\n"; }
    SetClipText(h, s);
}

void CodeView_SetWindowDrag(HWND h, bool on) { Get(h)->winDrag = on; }

bool CodeView_Find(HWND h, const std::wstring& what, bool back) {
    CV* cv = Get(h);
    size_t n = Lines(cv);
    if (!n || what.empty()) return false;
    std::wstring needle = what;
    CharLowerBuffW(&needle[0], (DWORD)needle.size());
    size_t start = cv->findLine < n ? cv->findLine : (cv->caret.line ? cv->caret.line : (Wrapping(cv) ? [&] { size_t a, b; RowToLine(cv, cv->top, a, b); return a; }() : cv->top));
    size_t col = cv->findLine < n ? cv->findCol + (back ? 0 : 1) : 0;
    Line ln;
    for (size_t k = 0; k <= n; k++) {
        size_t i = back ? (start + n - k) % n : (start + k) % n;
        cv->src->Get(i, ln);
        std::wstring t = ln.text;
        if (t.empty()) continue;
        CharLowerBuffW(&t[0], (DWORD)t.size());
        size_t p;
        if (!back) p = t.find(needle, k == 0 ? col : 0);
        else if (k == 0) p = col ? t.rfind(needle, col - 1) : std::wstring::npos;
        else p = t.rfind(needle);
        if (p == std::wstring::npos) continue;
        cv->findLine = i; cv->findCol = p; cv->findLen = needle.size();
        cv->anchor = { i, p }; cv->caret = { i, p + needle.size() };   // selected, so Ctrl+C copies the match
        EnsureVisible(h, cv, i);
        InvalidateRect(h, nullptr, FALSE);
        return true;
    }
    return false;
}

void CodeView_SetWrap(HWND h, bool on) {
    CV* cv = Get(h);
    if (cv->wrap == on) return;
    cv->wrap = on;
    if (on) cv->left = 0;
    UpdateScroll(h, cv);
    InvalidateRect(h, nullptr, FALSE);
}

void CodeView_SetFontPt(HWND h, int pt) {
    CV* cv = Get(h);
    if (pt < 6 || pt > 36 || (pt == cv->pt && cv->font)) return;
    cv->pt = pt;
    MakeFont(h, cv);
    UpdateScroll(h, cv);
    InvalidateRect(h, nullptr, FALSE);
}

void CodeView_GotoLine(HWND h, size_t line) {
    CV* cv = Get(h);
    size_t n = Lines(cv);
    if (!n || !line) return;
    size_t i = cv->src->IndexOf(line);
    if (i >= n) i = n - 1;
    Line ln; cv->src->Get(i, ln);
    cv->anchor = { i, 0 }; cv->caret = { i, ln.text.size() };
    cv->findLine = (size_t)-1; cv->findLen = 0;
    { long long r = (long long)LineToRow(cv, i); ScrollTo(h, cv, r - 3, 0); }
    Notify(h, CVN_CARET);
}

std::wstring CodeView_WordAtCaret(HWND h) {
    CV* cv = Get(h);
    Pos a, b; SelRange(cv, a, b);
    return WordAt(cv, a);
}
size_t CodeView_CaretLineNo(HWND h) { CV* cv = Get(h); return Lines(cv) ? cv->src->LineNo(cv->caret.line < Lines(cv) ? cv->caret.line : Lines(cv) - 1) : 0; }
std::wstring CodeView_Note(HWND h) { CV* cv = Get(h); return cv->caret.line < Lines(cv) ? cv->src->Note(cv->caret.line) : L""; }
void CodeView_Highlight(HWND h, const std::wstring& word) { Get(h)->hi = word; InvalidateRect(h, nullptr, FALSE); }

void CodeView_Zoom(HWND h, int d) { CodeView_SetFontPt(h, Get(h)->pt + d); }
