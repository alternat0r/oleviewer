// graphview.cpp - GDI+ canvas, diagram control and PNG export
#include <windows.h>
#include <windowsx.h>
#include <objidl.h>
#include <gdiplus.h>
#include "graphview.h"
#include <cmath>

using namespace Gdiplus;

static ULONG_PTR g_gdipToken;
static bool EnsureGdiplus() {
    if (g_gdipToken) return true;
    GdiplusStartupInput in;
    return GdiplusStartup(&g_gdipToken, &in, nullptr) == Ok;
}

static Color C(uint32_t rgb, BYTE a = 255) { return Color(a, (BYTE)(rgb >> 16), (BYTE)(rgb >> 8), (BYTE)rgb); }

class GdipCanvas : public Canvas {
    Graphics& g;
    Font* fonts[4] = {};                  // [bold][size class]
    FontFamily family;
public:
    explicit GdipCanvas(Graphics& gr) : g(gr), family(L"Arial") {}
    ~GdipCanvas() { for (auto f : fonts) delete f; }
    void RoundRect(float x, float y, float w, float h, float r, uint32_t fill, uint32_t stroke, float sw, bool dashed) override {
        GraphicsPath p;
        float d = r * 2;
        p.AddArc(x, y, d, d, 180, 90); p.AddArc(x + w - d, y, d, d, 270, 90);
        p.AddArc(x + w - d, y + h - d, d, d, 0, 90); p.AddArc(x, y + h - d, d, d, 90, 90);
        p.CloseFigure();
        SolidBrush shadow(C(0x000000, 28));
        Matrix m; m.Translate(1.5f, 2.0f);
        GraphicsPath sp; sp.AddPath(&p, FALSE); sp.Transform(&m);
        g.FillPath(&shadow, &sp);
        SolidBrush b(C(fill)); g.FillPath(&b, &p);
        Pen pen(C(stroke), sw);
        if (dashed) pen.SetDashStyle(DashStyleDash);
        g.DrawPath(&pen, &p);
    }
    void Bezier(const float* q, uint32_t color, float width, bool dashed) override {
        Pen pen(C(color), width);
        if (dashed) pen.SetDashStyle(DashStyleDash);
        g.DrawBezier(&pen, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
    }
    void Triangle(const float* q, uint32_t color) override {
        PointF pts[3] = { PointF(q[0], q[1]), PointF(q[2], q[3]), PointF(q[4], q[5]) };
        SolidBrush b(C(color));
        g.FillPolygon(&b, pts, 3);
    }
    void Text(float x, float baseline, const std::wstring& s, float size, bool bold, uint32_t color) override {
        int idx = (bold ? 2 : 0) + (size >= 9.5f ? 1 : 0);
        if (!fonts[idx]) fonts[idx] = new Font(&family, size, bold ? FontStyleBold : FontStyleRegular, UnitPixel);
        int style = bold ? FontStyleBold : FontStyleRegular;
        float ascent = size * family.GetCellAscent(style) / family.GetEmHeight(style);
        SolidBrush b(C(color));
        g.DrawString(s.c_str(), (INT)s.size(), fonts[idx], PointF(x, baseline - ascent), StringFormat::GenericTypographic(), &b);
    }
};

static void Setup(Graphics& g) {
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintAntiAlias);      // no grid-fit: keeps weight/spacing when zoomed out
    g.SetPixelOffsetMode(PixelOffsetModeHalf);
}

bool RenderGraphPng(const Graph& gr, float scale, Bytes& png) {
    png.clear();
    if (!EnsureGdiplus() || gr.nodes.empty()) return false;
    int w = (int)(gr.width * scale) + 1, h = (int)(gr.height * scale) + 1;
    if (w > 16000 || h > 16000) { float f = 16000.0f / (w > h ? w : h); scale *= f; w = (int)(w * f); h = (int)(h * f); }
    Bitmap bmp(w, h, PixelFormat32bppARGB);
    {
        Graphics g(&bmp);
        Setup(g);
        g.Clear(C(0xFFFFFF));
        g.ScaleTransform(scale, scale);
        GdipCanvas c(g);
        DrawGraph(gr, c, 0, 0);
    }
    static const CLSID pngEnc = { 0x557CF406, 0x1A04, 0x11D3, { 0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E } };
    IStream* st = nullptr;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &st))) return false;
    bool ok = bmp.Save(st, &pngEnc, nullptr) == Ok;
    if (ok) {
        HGLOBAL hg; GetHGlobalFromStream(st, &hg);
        STATSTG ss; st->Stat(&ss, STATFLAG_NONAME);
        const uint8_t* p = (const uint8_t*)GlobalLock(hg);
        png.assign(p, p + (size_t)ss.cbSize.QuadPart);
        GlobalUnlock(hg);
    }
    st->Release();
    return ok;
}

// ------------------------------------------------------------------ control
struct GV {
    const Graph* g = nullptr;
    float zoom = 1, ox = 0, oy = 0, ppp = 1;     // ppp: pixels per point at zoom 1
    int hover = -1;
    bool panning = false, moved = false;
    POINT last = {};
};
// "+" and "-" buttons in the lower right corner
static void ZoomButtons(HWND h, const GV* v, RECT& plus, RECT& minus) {
    int sz = (int)(26 * v->ppp / 1.333f + 0.5f), gap = 4, mgn = (int)(14 * v->ppp / 1.333f + 0.5f);
    RECT rc; GetClientRect(h, &rc);
    minus = { rc.right - mgn - sz, rc.bottom - mgn - sz, rc.right - mgn, rc.bottom - mgn };
    plus = { minus.left, minus.top - gap - sz, minus.right, minus.top - gap };
}
static int ZoomButtonAt(HWND h, const GV* v, POINT p) {      // 1 = plus, -1 = minus, 0 = none
    if (!v->g || v->g->nodes.empty()) return 0;
    RECT a, b; ZoomButtons(h, v, a, b);
    if (PtInRect(&a, p)) return 1;
    if (PtInRect(&b, p)) return -1;
    return 0;
}
static GV* Get(HWND h) { return (GV*)GetWindowLongPtrW(h, GWLP_USERDATA); }

static void ToGraph(GV* v, int x, int y, float& gx, float& gy) {
    float s = v->zoom * v->ppp;
    gx = (x - v->ox) / s; gy = (y - v->oy) / s;
}

static void Paint(HWND h, GV* v) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(h, &ps);
    RECT rc; GetClientRect(h, &rc);
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right ? rc.right : 1, rc.bottom ? rc.bottom : 1);
    HGDIOBJ old = SelectObject(mem, bmp);
    {
        Graphics g(mem);
        Setup(g);
        g.Clear(C(0xF7F8FA));
        // dotted grid for orientation
        SolidBrush dot(C(0xDDE1E6));
        float step = 24 * v->zoom * v->ppp;
        if (step >= 8)
            for (float y = fmodf(v->oy, step); y < rc.bottom; y += step)
                for (float x = fmodf(v->ox, step); x < rc.right; x += step) g.FillRectangle(&dot, x, y, 1.6f, 1.6f);
        if (v->g && !v->g->nodes.empty()) {
            GraphicsState s = g.Save();
            g.TranslateTransform(v->ox, v->oy);
            g.ScaleTransform(v->zoom * v->ppp, v->zoom * v->ppp);
            GdipCanvas c(g);
            DrawGraph(*v->g, c, 0, 0, v->hover);
            g.Restore(s);
        }
        // header + hint (screen space)
        FontFamily fam(L"Segoe UI");
        Font f(&fam, 9.0f, FontStyleRegular, UnitPoint);
        SolidBrush tb(C(0x5A6270));
        std::wstring head;
        if (!v->g) head = L"Open a document to see its flow diagram.";
        else if (v->g->nodes.empty()) head = v->g->title + (v->g->title == L"Macro flow" ? L": no VBA macros in this document." : L": nothing to show.");
        else {
            wchar_t b[160];
            swprintf(b, 160, L"%s  \x2022  %u nodes, %u links  \x2022  %d%%   (drag = pan, Ctrl+wheel = zoom, click a box = show its code)",
                     v->g->title.c_str(), (unsigned)v->g->nodes.size(), (unsigned)v->g->edges.size(), (int)(v->zoom * 100 + 0.5f));
            head = b;
        }
        g.DrawString(head.c_str(), -1, &f, PointF(8, 6), &tb);
        if (v->g && !v->g->nodes.empty()) {
            RECT pr, mr; ZoomButtons(h, v, pr, mr);
            Font bf(&fam, 13.0f, FontStyleBold, UnitPoint);
            StringFormat sf; sf.SetAlignment(StringAlignmentCenter); sf.SetLineAlignment(StringAlignmentCenter);
            Pen border(C(0xB8C0CC), 1.0f);
            for (int k = 0; k < 2; k++) {
                const RECT& r = k == 0 ? pr : mr;
                SolidBrush fill(Color(235, 255, 255, 255));
                g.FillRectangle(&fill, (INT)r.left, (INT)r.top, (INT)(r.right - r.left), (INT)(r.bottom - r.top));
                g.DrawRectangle(&border, (INT)r.left, (INT)r.top, (INT)(r.right - r.left - 1), (INT)(r.bottom - r.top - 1));
                RectF rf((REAL)r.left, (REAL)r.top, (REAL)(r.right - r.left), (REAL)(r.bottom - r.top));
                g.DrawString(k == 0 ? L"+" : L"\x2212", -1, &bf, rf, &sf, &tb);
            }
        }
    }
    BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(h, &ps);
}

static void ZoomAt(HWND h, GV* v, float nz, int cx, int cy) {
    if (nz < 0.15f) nz = 0.15f;
    if (nz > 4.0f) nz = 4.0f;
    float gx, gy; ToGraph(v, cx, cy, gx, gy);
    v->zoom = nz;
    float s = v->zoom * v->ppp;
    v->ox = cx - gx * s; v->oy = cy - gy * s;
    InvalidateRect(h, nullptr, FALSE);
}

static LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    GV* v = Get(h);
    switch (m) {
    case WM_NCCREATE: {
        v = new GV;
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)v);
        HDC dc = GetDC(h); v->ppp = GetDeviceCaps(dc, LOGPIXELSX) / 72.0f; ReleaseDC(h, dc);
        EnsureGdiplus();
        break;
    }
    case WM_NCDESTROY: delete v; SetWindowLongPtrW(h, GWLP_USERDATA, 0); break;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: Paint(h, v); return 0;
    case WM_SIZE: InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_GETDLGCODE: return DLGC_WANTARROWS;
    case WM_LBUTTONDBLCLK: case WM_LBUTTONDOWN:
        SetFocus(h);
        if (int zb = ZoomButtonAt(h, v, { GET_X_LPARAM(l), GET_Y_LPARAM(l) })) {
            RECT rc; GetClientRect(h, &rc);
            ZoomAt(h, v, v->zoom * (zb > 0 ? 1.2f : 1 / 1.2f), rc.right / 2, rc.bottom / 2);
            return 0;
        }
        if (m == WM_LBUTTONDBLCLK) {
            if (v->hover >= 0) SendMessageW(GetParent(h), GVN_ACTIVATE, (WPARAM)v->hover, 0);
            return 0;
        }
        v->panning = true; v->moved = false;
        v->last = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        SetCapture(h);
        return 0;
    case WM_MOUSEMOVE: {
        POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        if (v->panning) {
            if (abs(p.x - v->last.x) + abs(p.y - v->last.y) > 0) v->moved = true;
            v->ox += p.x - v->last.x; v->oy += p.y - v->last.y;
            v->last = p;
            InvalidateRect(h, nullptr, FALSE);
        } else if (v->g) {
            float gx, gy; ToGraph(v, p.x, p.y, gx, gy);
            int hit = v->g->HitTest(gx, gy);
            if (hit != v->hover) { v->hover = hit; InvalidateRect(h, nullptr, FALSE); }
        }
        SetCursor(LoadCursor(nullptr, v->panning ? IDC_SIZEALL : v->hover >= 0 ? IDC_HAND : IDC_ARROW));
        return 0;
    }
    case WM_LBUTTONUP:
        if (v->panning) {
            bool click = !v->moved;
            v->panning = false; ReleaseCapture();
            if (click && v->g) {                               // a click without dragging opens the code behind the node
                float gx, gy; ToGraph(v, GET_X_LPARAM(l), GET_Y_LPARAM(l), gx, gy);
                int hit = v->g->HitTest(gx, gy);
                if (hit >= 0) SendMessageW(GetParent(h), GVN_ACTIVATE, (WPARAM)hit, 0);
            }
        }
        return 0;
    case WM_KEYDOWN:
        if (w == VK_RETURN && v->hover >= 0) SendMessageW(GetParent(h), GVN_ACTIVATE, (WPARAM)v->hover, 0);
        else if (w == VK_LEFT || w == VK_RIGHT || w == VK_UP || w == VK_DOWN) {
            float d = 40;
            v->ox += w == VK_LEFT ? d : w == VK_RIGHT ? -d : 0;
            v->oy += w == VK_UP ? d : w == VK_DOWN ? -d : 0;
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(l) == HTCLIENT) { POINT cp; GetCursorPos(&cp); ScreenToClient(h, &cp); if (ZoomButtonAt(h, v, cp)) { SetCursor(LoadCursor(nullptr, IDC_HAND)); return TRUE; } SetCursor(LoadCursor(nullptr, v->hover >= 0 ? IDC_HAND : IDC_ARROW)); return TRUE; }
        break;
    case WM_MOUSEWHEEL: case WM_MOUSEHWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(w);
        if (m == WM_MOUSEWHEEL && (GET_KEYSTATE_WPARAM(w) & MK_CONTROL)) {
            POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) }; ScreenToClient(h, &p);
            ZoomAt(h, v, v->zoom * (delta > 0 ? 1.15f : 1 / 1.15f), p.x, p.y);
        } else if (m == WM_MOUSEHWHEEL || (GET_KEYSTATE_WPARAM(w) & MK_SHIFT)) { v->ox += (m == WM_MOUSEHWHEEL ? -delta : delta) / 2.0f; InvalidateRect(h, nullptr, FALSE); }
        else { v->oy += delta / 2.0f; InvalidateRect(h, nullptr, FALSE); }
        return 0;
    }
    }
    return DefWindowProcW(h, m, w, l);
}

void GraphView_Register(HINSTANCE hi) {
    WNDCLASSW wc = {};
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = Proc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = GV_CLASS;
    RegisterClassW(&wc);
}

void GraphView_Fit(HWND h) {
    GV* v = Get(h);
    if (!v->g || v->g->nodes.empty()) { v->zoom = 1; v->ox = v->oy = 0; InvalidateRect(h, nullptr, FALSE); return; }
    RECT rc; GetClientRect(h, &rc);
    float top = 28;
    float zx = rc.right / (v->g->width * v->ppp), zy = (rc.bottom - top) / (v->g->height * v->ppp);
    float z = zx < zy ? zx : zy;
    if (z > 1) z = 1;
    if (z < 0.15f) z = 0.15f;
    v->zoom = z;
    float s = z * v->ppp;
    v->ox = (rc.right - v->g->width * s) / 2; if (v->ox < 0) v->ox = 0;
    v->oy = top + ((rc.bottom - top) - v->g->height * s) / 2; if (v->oy < top) v->oy = top;
    InvalidateRect(h, nullptr, FALSE);
}

void GraphView_SetGraph(HWND h, const Graph* g) {
    GV* v = Get(h);
    v->g = g; v->hover = -1;
    GraphView_Fit(h);
}

void GraphView_Zoom(HWND h, int d) {
    GV* v = Get(h);
    RECT rc; GetClientRect(h, &rc);
    if (!d) { GraphView_Fit(h); return; }
    ZoomAt(h, v, v->zoom * (d > 0 ? 1.2f : 1 / 1.2f), rc.right / 2, rc.bottom / 2);
}

int GraphView_Hover(HWND h) { return Get(h)->hover; }
