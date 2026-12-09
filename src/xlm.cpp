// xlm.cpp - BIFF8 workbook reader for Excel 4.0 (XLM) macro sheets (see xlm.h).
// References: [MS-XLS] records, Ptg tokens, Ftab / Cetab; [MS-OFFCRYPTO] RC4 and RC4 CryptoAPI.
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include "xlm.h"
#include <cwctype>
#include <cmath>
#include <algorithm>

namespace {

uint16_t U16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
uint32_t U32(const uint8_t* p) { return (uint32_t)(p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24); }
double F64(const uint8_t* p) { double d; memcpy(&d, p, 8); return d; }

// ------------------------------------------------------------------ function table
struct Fn { uint16_t id; int args; const char* name; };
const Fn kFn[] = {
#include "xlmtab.inc"
};
const Fn* FindFn(uint16_t id) {
    size_t lo = 0, hi = sizeof(kFn) / sizeof(kFn[0]);
    while (lo < hi) { size_t m = (lo + hi) / 2; if (kFn[m].id < id) lo = m + 1; else hi = m; }
    return lo < sizeof(kFn) / sizeof(kFn[0]) && kFn[lo].id == id ? &kFn[lo] : nullptr;
}
std::wstring FnName(uint16_t id) {
    const Fn* f = FindFn(id);
    if (f) { std::wstring s; for (const char* p = f->name; *p; p++) s += (wchar_t)*p; return s; }
    wchar_t b[24]; swprintf(b, 24, (id & 0x8000) ? L"COMMAND_%u" : L"FUNCTION_%u", id & 0x7FFF);
    return b;
}

XPtr Mk(XNode::K k) { XPtr p = std::make_shared<XNode>(); p->k = k; return p; }
XPtr Bad(const std::wstring& why) { XPtr p = Mk(XNode::BAD); p->s = why; return p; }

// ------------------------------------------------------------------ records
struct Rec { uint16_t type; size_t off; const uint8_t* d; uint16_t len; };

std::vector<Rec> Records(const Bytes& s, size_t from = 0) {
    std::vector<Rec> r;
    size_t p = from;
    while (p + 4 <= s.size()) {
        uint16_t t = U16(&s[p]), l = U16(&s[p + 2]);
        if (p + 4 + l > s.size()) break;
        r.push_back({ t, p, &s[p + 4], l });
        p += 4 + l;
    }
    return r;
}

// XLUnicodeString with cch already read; f = flags byte position. Returns chars, advances p.
std::wstring Chars(const uint8_t* d, size_t len, size_t& p, size_t cch, bool high) {
    std::wstring s;
    for (size_t i = 0; i < cch; i++) {
        if (high) { if (p + 2 > len) break; s += (wchar_t)U16(d + p); p += 2; }
        else { if (p + 1 > len) break; s += (wchar_t)d[p]; p += 1; }
    }
    return s;
}

// Shared strings: one XLUnicodeRichExtendedString after another, spilling over CONTINUE records.
void ReadSst(const std::vector<Rec>& recs, size_t at, std::vector<std::wstring>& out) {
    std::vector<std::pair<const uint8_t*, size_t>> seg{ { recs[at].d, recs[at].len } };
    for (size_t i = at + 1; i < recs.size() && recs[i].type == 0x003C; i++) seg.push_back({ recs[i].d, recs[i].len });
    size_t si = 0, p = 8;
    if (seg[0].second < 8) return;
    uint32_t count = U32(seg[0].first + 4);
    auto need = [&](size_t n) {                     // move to the next segment when the current one is used up
        while (si < seg.size() && p + n > seg[si].second && p >= seg[si].second) { si++; p = 0; }
        return si < seg.size() && p + n <= seg[si].second;
    };
    for (uint32_t k = 0; k < count && k < 2000000; k++) {
        if (!need(3)) return;
        const uint8_t* d = seg[si].first;
        size_t cch = U16(d + p); uint8_t fl = d[p + 2]; p += 3;
        size_t runs = 0, ext = 0;
        if (fl & 0x08) { if (!need(2)) return; runs = U16(seg[si].first + p); p += 2; }
        if (fl & 0x04) { if (!need(4)) return; ext = U32(seg[si].first + p); p += 4; }
        bool high = fl & 1;
        std::wstring s;
        while (s.size() < cch) {
            if (p >= seg[si].second) {               // characters continue: new flags byte first
                si++; p = 0;
                if (si >= seg.size() || seg[si].second < 1) { out.push_back(s); return; }
                high = seg[si].first[0] & 1; p = 1;
            }
            size_t len = seg[si].second;
            s += Chars(seg[si].first, len, p, std::min(cch - s.size(), (len - p) / (high ? 2 : 1)), high);
            if (p + (high ? 2 : 1) > len && s.size() < cch) p = len;
        }
        out.push_back(s);
        size_t skip = runs * 4 + ext;
        while (skip) {
            if (p >= seg[si].second) { si++; p = 0; if (si >= seg.size()) return; }
            size_t take = std::min(skip, seg[si].second - p);
            p += take; skip -= take;
        }
    }
}

std::wstring NumText(double d) {
    wchar_t b[64];
    if (d == std::floor(d) && std::fabs(d) < 1e15) swprintf(b, 64, L"%.0f", d); else swprintf(b, 64, L"%.15g", d);
    return b;
}
double Rk(uint32_t rk) {
    double d;
    if (rk & 2) d = (double)((int32_t)rk >> 2);
    else { uint64_t v = (uint64_t)(rk & 0xFFFFFFFC) << 32; memcpy(&d, &v, 8); }
    return rk & 1 ? d / 100 : d;
}

// ------------------------------------------------------------------ formula tokens -> tree
class Ptg {
public:
    const XlmBook& b;
    Ptg(const XlmBook& book) : b(book) {}

    XPtr Parse(const uint8_t* p, size_t n) {
        std::vector<XPtr> st;
        size_t i = 0;
        auto pop = [&]() -> XPtr { if (st.empty()) return Bad(L"?"); XPtr x = st.back(); st.pop_back(); return x; };
        while (i < n) {
            uint8_t t = p[i++];
            uint8_t base = t >= 0x20 ? (uint8_t)((t & 0x1F) | 0x20) : t;   // class variants 0x40 / 0x60 -> 0x20
            auto have = [&](size_t k) { return i + k <= n; };
            if (t >= 0x03 && t <= 0x11) {                                // binary operators
                static const wchar_t* op[] = { L"+", L"-", L"*", L"/", L"^", L"&", L"<", L"<=", L"=", L">=", L">", L"<>", L" ", L",", L":" };
                XPtr r = pop(), l = pop(), x = Mk(XNode::BIN);
                x->s = op[t - 3]; x->a = { l, r }; st.push_back(x); continue;
            }
            switch (base) {
            case 0x01: case 0x02: if (!have(4)) return Bad(L"truncated"); i += 4; st.push_back(Bad(L"shared formula")); break;
            case 0x12: break;                                           // unary plus
            case 0x13: { XPtr x = Mk(XNode::NEG); x->a = { pop() }; st.push_back(x); break; }
            case 0x14: { XPtr x = Mk(XNode::PCT); x->a = { pop() }; st.push_back(x); break; }
            case 0x15: { XPtr x = Mk(XNode::PAREN); x->a = { pop() }; st.push_back(x); break; }
            case 0x16: st.push_back(Mk(XNode::MISS)); break;
            case 0x17: {
                if (!have(2)) return Bad(L"truncated");
                size_t cch = p[i]; bool high = p[i + 1] & 1; i += 2;
                XPtr x = Mk(XNode::STR); x->s = Chars(p, n, i, cch, high); st.push_back(x); break;
            }
            case 0x18: return Bad(L"extended token");
            case 0x19: {
                if (!have(3)) return Bad(L"truncated");
                uint8_t g = p[i]; uint16_t w = U16(p + i + 1); i += 3;
                if (g & 0x04) i += (size_t)(w + 1) * 2;                 // CHOOSE jump table
                if (g & 0x10) { XPtr x = Mk(XNode::FUNC); x->s = L"SUM"; x->a = { pop() }; st.push_back(x); }
                break;
            }
            case 0x1C: {
                if (!have(1)) return Bad(L"truncated");
                static const struct { uint8_t c; const wchar_t* t; } errs[] = { { 0, L"#NULL!" }, { 7, L"#DIV/0!" }, { 15, L"#VALUE!" },
                    { 23, L"#REF!" }, { 29, L"#NAME?" }, { 36, L"#NUM!" }, { 42, L"#N/A" } };
                XPtr x = Mk(XNode::ERR); x->s = L"#ERR";
                for (auto& e : errs) if (e.c == p[i]) x->s = e.t;
                i++; st.push_back(x); break;
            }
            case 0x1D: { if (!have(1)) return Bad(L"truncated"); XPtr x = Mk(XNode::BOOL); x->n = p[i++] ? 1 : 0; st.push_back(x); break; }
            case 0x1E: { if (!have(2)) return Bad(L"truncated"); XPtr x = Mk(XNode::NUM); x->n = U16(p + i); i += 2; st.push_back(x); break; }
            case 0x1F: { if (!have(8)) return Bad(L"truncated"); XPtr x = Mk(XNode::NUM); x->n = F64(p + i); i += 8; st.push_back(x); break; }
            case 0x20: { if (!have(7)) return Bad(L"truncated"); i += 7; XPtr x = Mk(XNode::ARRAY); x->s = L"{array}"; st.push_back(x); break; }
            case 0x21: case 0x22: {                                     // function, fixed / variable arguments
                size_t args;
                uint16_t id;
                if (base == 0x21) {
                    if (!have(2)) return Bad(L"truncated");
                    id = U16(p + i); i += 2;
                    const Fn* f = FindFn(id);
                    args = f && f->args >= 0 ? (size_t)f->args : 1;
                } else {
                    if (!have(3)) return Bad(L"truncated");
                    args = p[i] & 0x7F; id = U16(p + i + 1); i += 3;
                }
                XPtr x = Mk(XNode::FUNC);
                if (args > st.size()) return Bad(L"bad argument count");
                x->a.assign(st.end() - args, st.end()); st.resize(st.size() - args);
                if ((id & 0x7FFF) == 0xFF && !x->a.empty()) {          // user-defined: first argument is the name
                    XPtr nm = x->a[0]; x->a.erase(x->a.begin());
                    x->s = nm->k == XNode::NAME || nm->k == XNode::STR ? nm->s : L"CALL_UDF";
                } else x->s = FnName(id);
                st.push_back(x); break;
            }
            case 0x38: {                                                // command-equivalent function
                if (!have(2)) return Bad(L"truncated");
                size_t args = p[i]; uint16_t id = 0x8000 | p[i + 1]; i += 2;
                if (args > st.size()) return Bad(L"bad argument count");
                XPtr x = Mk(XNode::FUNC); x->s = FnName(id);
                x->a.assign(st.end() - args, st.end()); st.resize(st.size() - args);
                st.push_back(x); break;
            }
            case 0x23: {
                if (!have(4)) return Bad(L"truncated");
                uint32_t k = U32(p + i); i += 4;
                XPtr x = Mk(XNode::NAME);
                x->s = k >= 1 && k <= b.names.size() ? b.names[k - 1].name : L"NAME_" + std::to_wstring(k);
                st.push_back(x); break;
            }
            case 0x39: {
                if (!have(6)) return Bad(L"truncated");
                uint32_t k = U32(p + i + 2); i += 6;
                XPtr x = Mk(XNode::NAME);
                x->s = k >= 1 && k <= b.names.size() ? b.names[k - 1].name : L"EXTNAME_" + std::to_wstring(k);
                st.push_back(x); break;
            }
            case 0x24: case 0x2C: case 0x2A: {
                if (!have(4)) return Bad(L"truncated");
                XPtr x = Mk(base == 0x2A ? XNode::ERR : XNode::REF);
                x->row = U16(p + i); x->col = U16(p + i + 2) & 0x3FFF; i += 4;
                if (base == 0x2A) x->s = L"#REF!";
                st.push_back(x); break;
            }
            case 0x25: case 0x2D: case 0x2B: {
                if (!have(8)) return Bad(L"truncated");
                XPtr x = Mk(base == 0x2B ? XNode::ERR : XNode::AREA);
                x->row = U16(p + i); x->row2 = U16(p + i + 2); x->col = U16(p + i + 4) & 0x3FFF; x->col2 = U16(p + i + 6) & 0x3FFF; i += 8;
                if (base == 0x2B) x->s = L"#REF!";
                st.push_back(x); break;
            }
            case 0x26: case 0x27: case 0x28: case 0x2E: case 0x2F: if (!have(6)) return Bad(L"truncated"); i += 6; break;   // memory headers
            case 0x29: if (!have(2)) return Bad(L"truncated"); i += 2; break;
            case 0x3A: case 0x3C: {
                if (!have(6)) return Bad(L"truncated");
                uint16_t ix = U16(p + i);
                XPtr x = Mk(base == 0x3C ? XNode::ERR : XNode::REF);
                x->sheet = ix < b.xti.size() ? b.xti[ix] : -2;
                x->row = U16(p + i + 2); x->col = U16(p + i + 4) & 0x3FFF; i += 6;
                if (base == 0x3C) x->s = L"#REF!";
                st.push_back(x); break;
            }
            case 0x3B: case 0x3D: {
                if (!have(10)) return Bad(L"truncated");
                uint16_t ix = U16(p + i);
                XPtr x = Mk(base == 0x3D ? XNode::ERR : XNode::AREA);
                x->sheet = ix < b.xti.size() ? b.xti[ix] : -2;
                x->row = U16(p + i + 2); x->row2 = U16(p + i + 4); x->col = U16(p + i + 6) & 0x3FFF; x->col2 = U16(p + i + 8) & 0x3FFF; i += 10;
                if (base == 0x3D) x->s = L"#REF!";
                st.push_back(x); break;
            }
            default: return Bad(L"unknown token");
            }
        }
        if (st.empty()) return Bad(L"empty");
        return st.back();
    }
};

// ------------------------------------------------------------------ formula text -> tree
class TextParser {
    const XlmBook& b;
    const std::wstring& s;
    size_t i = 0;
    int sheet, row, col;
    bool ok = true;
public:
    TextParser(const XlmBook& book, const std::wstring& text, int sh, int r, int c) : b(book), s(text), sheet(sh), row(r), col(c) {}
    XPtr Run() {
        Ws();
        if (i < s.size() && s[i] == L'=') i++;
        XPtr x = Cmp();
        Ws();
        return ok && i >= s.size() ? x : nullptr;
    }
private:
    void Ws() { while (i < s.size() && (s[i] == L' ' || s[i] == L'\t' || s[i] == L'\r' || s[i] == L'\n')) i++; }
    bool Eat(const wchar_t* o) { Ws(); size_t n = wcslen(o); if (!s.compare(i, n, o)) { i += n; return true; } return false; }
    XPtr Bin(const wchar_t* op, XPtr l, XPtr r) { XPtr x = Mk(XNode::BIN); x->s = op; x->a = { l, r }; return x; }
    XPtr Cmp() {
        XPtr l = Cat();
        for (;;) {
            const wchar_t* op = Eat(L"<>") ? L"<>" : Eat(L"<=") ? L"<=" : Eat(L">=") ? L">=" : Eat(L"<") ? L"<" : Eat(L">") ? L">" : Eat(L"=") ? L"=" : nullptr;
            if (!op) return l;
            l = Bin(op, l, Cat());
        }
    }
    XPtr Cat() { XPtr l = AddE(); while (Eat(L"&")) l = Bin(L"&", l, AddE()); return l; }
    XPtr AddE() {
        XPtr l = MulE();
        for (;;) { if (Eat(L"+")) l = Bin(L"+", l, MulE()); else if (Eat(L"-")) l = Bin(L"-", l, MulE()); else return l; }
    }
    XPtr MulE() {
        XPtr l = PowE();
        for (;;) { if (Eat(L"*")) l = Bin(L"*", l, PowE()); else if (Eat(L"/")) l = Bin(L"/", l, PowE()); else return l; }
    }
    XPtr PowE() { XPtr l = Una(); while (Eat(L"^")) l = Bin(L"^", l, Una()); return l; }
    XPtr Una() {
        if (Eat(L"-")) { XPtr x = Mk(XNode::NEG); x->a = { Una() }; return x; }
        if (Eat(L"+")) return Una();
        XPtr p = Prim();
        if (Eat(L"%")) { XPtr x = Mk(XNode::PCT); x->a = { p }; return x; }
        return p;
    }
    int SheetIndex(const std::wstring& n) {
        for (size_t k = 0; k < b.sheets.size(); k++) if (!_wcsicmp(b.sheets[k].name.c_str(), n.c_str())) return (int)k;
        return -2;
    }
    // A1 / $A$1 / R1C1 / R[1]C[-1] / RC; false if 'w' is not a reference.
    bool CellRef(const std::wstring& w, int& r, int& c, bool& relR, bool& relC) {
        size_t k = 0, n = w.size();
        relR = relC = false;
        if (n && towupper(w[0]) == L'R') {                          // R1C1
            k = 1; r = row;
            if (k < n && w[k] == L'[') { size_t e = w.find(L']', k); if (e == std::wstring::npos) return false; r = row + _wtoi(w.substr(k + 1, e - k - 1).c_str()); k = e + 1; relR = true; }
            else if (k < n && iswdigit(w[k])) { int v = 0; while (k < n && iswdigit(w[k])) v = v * 10 + (w[k++] - L'0'); r = v - 1; }
            else relR = true;
            if (k >= n || towupper(w[k]) != L'C') goto a1;
            k++; c = col;
            if (k < n && w[k] == L'[') { size_t e = w.find(L']', k); if (e == std::wstring::npos) return false; c = col + _wtoi(w.substr(k + 1, e - k - 1).c_str()); k = e + 1; relC = true; }
            else if (k < n && iswdigit(w[k])) { int v = 0; while (k < n && iswdigit(w[k])) v = v * 10 + (w[k++] - L'0'); c = v - 1; }
            else relC = true;
            return k == n && r >= 0 && c >= 0;
        }
    a1:
        k = 0; relR = relC = false;
        if (k < n && w[k] == L'$') k++;
        int cc = 0; size_t letters = 0;
        while (k < n && iswalpha(w[k]) && letters < 3) { cc = cc * 26 + (towupper(w[k]) - L'A' + 1); k++; letters++; }
        if (!letters) return false;
        if (k < n && w[k] == L'$') k++;
        if (k >= n || !iswdigit(w[k])) return false;
        int v = 0; while (k < n && iswdigit(w[k])) v = v * 10 + (w[k++] - L'0');
        if (k != n || !v) return false;
        r = v - 1; c = cc - 1;
        return true;
    }
    XPtr Prim() {
        Ws();
        if (i >= s.size()) { ok = false; return Bad(L"end"); }
        wchar_t ch = s[i];
        if (ch == L'(') { i++; XPtr x = Mk(XNode::PAREN); x->a = { Cmp() }; if (!Eat(L")")) ok = false; return x; }
        if (ch == L'"') {
            XPtr x = Mk(XNode::STR); i++;
            while (i < s.size()) { if (s[i] == L'"') { if (i + 1 < s.size() && s[i + 1] == L'"') { x->s += L'"'; i += 2; continue; } i++; return x; } x->s += s[i++]; }
            ok = false; return x;
        }
        if (iswdigit(ch) || (ch == L'.' && i + 1 < s.size() && iswdigit(s[i + 1]))) {
            size_t st = i;
            while (i < s.size() && (iswdigit(s[i]) || s[i] == L'.')) i++;
            if (i < s.size() && (s[i] == L'E' || s[i] == L'e')) { i++; if (i < s.size() && (s[i] == L'+' || s[i] == L'-')) i++; while (i < s.size() && iswdigit(s[i])) i++; }
            XPtr x = Mk(XNode::NUM); x->n = _wtof(s.substr(st, i - st).c_str()); return x;
        }
        if (ch == L'#') {
            size_t st = i++;
            while (i < s.size() && (iswalnum(s[i]) || s[i] == L'/' || s[i] == L'!' || s[i] == L'?')) i++;
            XPtr x = Mk(XNode::ERR); x->s = s.substr(st, i - st); return x;
        }
        int sh = -1;
        std::wstring w;
        if (ch == L'\'') {                                         // 'Sheet name'!A1
            i++;
            while (i < s.size()) { if (s[i] == L'\'') { if (i + 1 < s.size() && s[i + 1] == L'\'') { w += L'\''; i += 2; continue; } i++; break; } w += s[i++]; }
            if (i >= s.size() || s[i] != L'!') { ok = false; return Bad(L"sheet"); }
            i++; sh = SheetIndex(w); w.clear();
        }
        auto word = [&]() {
            std::wstring r;
            while (i < s.size() && (iswalnum(s[i]) || s[i] == L'_' || s[i] == L'.' || s[i] == L'$' || s[i] == L'[' || s[i] == L']' ||
                   (s[i] == L'-' && i > 0 && s[i - 1] == L'[') || s[i] == L'\\' || s[i] > 127)) r += s[i++];
            return r;
        };
        w = word();
        if (w.empty()) { ok = false; i++; return Bad(L"token"); }
        if (sh == -1 && i < s.size() && s[i] == L'!') { i++; sh = SheetIndex(w); w = word(); }
        Ws();
        if (sh == -1 && i < s.size() && s[i] == L'(') {          // function call
            i++;
            XPtr x = Mk(XNode::FUNC);
            for (auto& c : w) c = (wchar_t)towupper(c);
            x->s = w;
            Ws();
            if (i < s.size() && s[i] == L')') { i++; return x; }
            for (;;) {
                Ws();
                if (i < s.size() && (s[i] == L',' || s[i] == L')')) x->a.push_back(Mk(XNode::MISS));
                else x->a.push_back(Cmp());
                Ws();
                if (i < s.size() && s[i] == L',') { i++; continue; }
                if (i < s.size() && s[i] == L')') { i++; break; }
                ok = false; break;
            }
            return x;
        }
        if (!_wcsicmp(w.c_str(), L"TRUE") || !_wcsicmp(w.c_str(), L"FALSE")) { XPtr x = Mk(XNode::BOOL); x->n = towupper(w[0]) == L'T'; return x; }
        int r, c; bool rr, rc;
        size_t colon = std::wstring::npos;
        if (CellRef(w, r, c, rr, rc)) {
            XPtr x = Mk(XNode::REF); x->sheet = sh; x->row = r; x->col = c; x->relR = rr; x->relC = rc;
            if (i < s.size() && s[i] == L':') {                     // range
                size_t save = i; i++;
                std::wstring w2 = word();
                int r2, c2; bool a, bb;
                if (CellRef(w2, r2, c2, a, bb)) { x->k = XNode::AREA; x->row2 = r2; x->col2 = c2; } else i = save;
            }
            (void)colon;
            return x;
        }
        XPtr x = Mk(XNode::NAME); x->s = w; return x;
    }
};

// ------------------------------------------------------------------ decryption (default password only)
bool Digest(const wchar_t* alg, const std::vector<const Bytes*>& parts, uint8_t* out, ULONG len) {
    BCRYPT_ALG_HANDLE a = nullptr; BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptOpenAlgorithmProvider(&a, alg, nullptr, 0) < 0) return false;
    bool ok = BCryptCreateHash(a, &h, nullptr, 0, nullptr, 0, 0) >= 0;
    for (auto* p : parts) if (ok && !p->empty()) ok = BCryptHashData(h, (PUCHAR)p->data(), (ULONG)p->size(), 0) >= 0;
    if (ok) ok = BCryptFinishHash(h, out, len, 0) >= 0;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}

struct Rc4 {
    uint8_t S[256]; int x = 0, y = 0;
    Rc4(const uint8_t* k, size_t n) { for (int i = 0; i < 256; i++) S[i] = (uint8_t)i; for (int i = 0, j = 0; i < 256; i++) { j = (j + S[i] + k[i % n]) & 255; std::swap(S[i], S[j]); } }
    uint8_t Next() { x = (x + 1) & 255; y = (y + S[x]) & 255; std::swap(S[x], S[y]); return S[(S[x] + S[y]) & 255]; }
};

struct KeyMaker {
    bool cryptoApi = false;
    Bytes salt, pwd;
    unsigned keyBits = 128;
    Bytes h1;                                       // RC4: 5 bytes of the intermediate hash; CryptoAPI: SHA1(salt+password)
    bool Init() {
        if (cryptoApi) { uint8_t h[20]; if (!Digest(BCRYPT_SHA1_ALGORITHM, { &salt, &pwd }, h, 20)) return false; h1.assign(h, h + 20); return true; }
        uint8_t h0[16];
        if (!Digest(BCRYPT_MD5_ALGORITHM, { &pwd }, h0, 16)) return false;
        Bytes buf;
        for (int k = 0; k < 16; k++) { buf.insert(buf.end(), h0, h0 + 5); buf.insert(buf.end(), salt.begin(), salt.end()); }
        uint8_t h[16];
        if (!Digest(BCRYPT_MD5_ALGORITHM, { &buf }, h, 16)) return false;
        h1.assign(h, h + 5);
        return true;
    }
    Bytes Key(uint32_t block) const {
        Bytes blk(4); blk[0] = (uint8_t)block; blk[1] = (uint8_t)(block >> 8); blk[2] = (uint8_t)(block >> 16); blk[3] = (uint8_t)(block >> 24);
        uint8_t h[20];
        if (cryptoApi) {
            Digest(BCRYPT_SHA1_ALGORITHM, { &h1, &blk }, h, 20);
            if (keyBits == 40) { Bytes k(h, h + 5); k.resize(16, 0); return k; }
            return Bytes(h, h + std::min<size_t>(keyBits / 8, 20));
        }
        Digest(BCRYPT_MD5_ALGORITHM, { &h1, &blk }, h, 16);
        return Bytes(h, h + 16);
    }
};

// FILEPASS record data -> key maker, verified with the password. False if not RC4 or wrong password.
bool OpenFilePass(const uint8_t* d, size_t n, const wchar_t* password, KeyMaker& km, std::wstring& what) {
    if (n < 6) return false;
    uint16_t type = U16(d);
    if (type == 0) { what = L"XOR obfuscation (not supported)"; return false; }
    uint16_t vMaj = U16(d + 2), vMin = U16(d + 4);
    for (const wchar_t* p = password; *p; p++) { km.pwd.push_back((uint8_t)*p); km.pwd.push_back((uint8_t)(*p >> 8)); }
    Bytes ev, evh;
    if (vMaj == 1 && vMin == 1) {
        if (n < 6 + 48) return false;
        km.salt.assign(d + 6, d + 22); ev.assign(d + 22, d + 38); evh.assign(d + 38, d + 54);
        what = L"RC4";
    } else if (vMaj >= 2 && vMaj <= 4 && vMin == 2) {
        if (n < 14) return false;
        uint32_t hs = U32(d + 10);
        size_t h = 14;
        if (h + hs + 4 + 16 + 16 + 4 + 20 > n || hs < 32) return false;
        uint32_t ks = U32(d + h + 16);
        km.cryptoApi = true; km.keyBits = ks ? ks : 40;
        size_t v = h + hs;
        km.salt.assign(d + v + 4, d + v + 20); ev.assign(d + v + 20, d + v + 36); evh.assign(d + v + 40, d + v + 60);
        what = L"RC4 CryptoAPI, " + std::to_wstring(km.keyBits) + L"-bit key";
    } else { what = L"unsupported encryption version " + std::to_wstring(vMaj) + L"." + std::to_wstring(vMin); return false; }
    if (!km.Init()) return false;
    Bytes k = km.Key(0);
    Rc4 rc(k.data(), k.size());
    Bytes v(16), vh(evh.size());
    for (size_t i = 0; i < 16; i++) v[i] = ev[i] ^ rc.Next();
    for (size_t i = 0; i < evh.size(); i++) vh[i] = evh[i] ^ rc.Next();
    uint8_t h[20];
    if (km.cryptoApi) { Digest(BCRYPT_SHA1_ALGORITHM, { &v }, h, 20); return !memcmp(h, vh.data(), 20); }
    Digest(BCRYPT_MD5_ALGORITHM, { &v }, h, 16);
    return !memcmp(h, vh.data(), 16);
}

// Decrypts record data in place (headers, BOF, FILEPASS and BOUNDSHEET positions are never encrypted).
void DecryptStream(Bytes& s, const KeyMaker& km) {
    uint32_t curBlock = 0xFFFFFFFF;
    uint8_t ks[1024];
    auto keyAt = [&](size_t pos) {
        uint32_t blk = (uint32_t)(pos / 1024);
        if (blk != curBlock) {
            Bytes k = km.Key(blk);
            Rc4 rc(k.data(), k.size());
            for (int i = 0; i < 1024; i++) ks[i] = rc.Next();
            curBlock = blk;
        }
        return ks[pos % 1024];
    };
    size_t p = 0;
    while (p + 4 <= s.size()) {
        uint16_t t = U16(&s[p]), l = U16(&s[p + 2]);
        size_t d = p + 4, e = std::min(s.size(), d + l);
        bool plain = t == 0x0809 || t == 0x002F || t == 0x0194 || t == 0x0195 || t == 0x00E1 || t == 0x0196 || t == 0x0138;
        if (t == 0x002F) { s[p] = 0; s[p + 1] = 0; std::fill(s.begin() + d, s.begin() + e, 0); }   // neutralize FILEPASS, like other tools do
        else if (!plain) for (size_t k = (t == 0x0085 ? d + 4 : d); k < e; k++) s[k] ^= keyAt(k);
        p = d + l;
    }
}

const wchar_t* kVis[] = { L"visible", L"hidden", L"very hidden" };

std::wstring Quote(const std::wstring& s) {
    std::wstring r = L"\"";
    for (wchar_t c : s) { if (c == L'"') r += L"\"\""; else if (c == L'\r') r += L"\\r"; else if (c == L'\n') r += L"\\n"; else if (c < 32) r += L'.'; else r += c; }
    return r + L"\"";
}

void ToText(const XlmBook& b, const XPtr& x, int sheet, std::wstring& o, int depth = 0) {
    if (!x) { o += L"?"; return; }
    if (depth > 200) { o += L"..."; return; }
    switch (x->k) {
    case XNode::NUM: o += NumText(x->n); break;
    case XNode::STR: o += Quote(x->s); break;
    case XNode::BOOL: o += x->n ? L"TRUE" : L"FALSE"; break;
    case XNode::ERR: o += x->s; break;
    case XNode::MISS: break;
    case XNode::REF: o += XlmRef(b, x->sheet, x->row, x->col, sheet); break;
    case XNode::AREA: o += XlmRef(b, x->sheet, x->row, x->col, sheet) + L":" + XlmCellName(x->row2, x->col2); break;
    case XNode::NAME: o += x->s; break;
    case XNode::FUNC:
        o += x->s + L"(";
        for (size_t k = 0; k < x->a.size(); k++) { if (k) o += L","; ToText(b, x->a[k], sheet, o, depth + 1); }
        o += L")"; break;
    case XNode::BIN: ToText(b, x->a[0], sheet, o, depth + 1); o += x->s; ToText(b, x->a[1], sheet, o, depth + 1); break;
    case XNode::NEG: o += L"-"; ToText(b, x->a[0], sheet, o, depth + 1); break;
    case XNode::PCT: ToText(b, x->a[0], sheet, o, depth + 1); o += L"%"; break;
    case XNode::PAREN: o += L"("; ToText(b, x->a[0], sheet, o, depth + 1); o += L")"; break;
    case XNode::ARRAY: o += x->s; break;
    default: o += L"<" + x->s + L">"; break;
    }
}

} // namespace

// ------------------------------------------------------------------ public
bool XlmIsBiff8(const Bytes& s) { return s.size() >= 8 && U16(&s[0]) == 0x0809 && U16(&s[2]) >= 8 && U16(&s[4]) == 0x0600; }

const wchar_t* XlmVisibility(int vis) { return vis >= 0 && vis <= 2 ? kVis[vis] : L"?"; }

bool XlmIsAutoName(const std::wstring& name, bool* close) {
    std::wstring l = name;
    for (auto& c : l) c = (wchar_t)towlower(c);
    if (close) *close = !l.compare(0, 10, L"auto_close");
    return !l.compare(0, 9, L"auto_open") || !l.compare(0, 10, L"auto_close");
}

std::wstring XlmCellName(int row, int col) {
    std::wstring c;
    for (int v = col + 1; v > 0; v = (v - 1) / 26) c.insert(c.begin(), (wchar_t)(L'A' + (v - 1) % 26));
    return c + std::to_wstring(row + 1);
}

std::wstring XlmRef(const XlmBook& b, int sheet, int row, int col, int fromSheet) {
    std::wstring s;
    if (sheet == -2) s = L"[external]!";
    else if (sheet >= 0 && sheet != fromSheet && sheet < (int)b.sheets.size()) {
        const std::wstring& n = b.sheets[sheet].name;
        bool plain = !n.empty();
        for (wchar_t c : n) if (!(iswalnum(c) || c == L'_')) plain = false;
        s = plain ? n + L"!" : L"'" + n + L"'!";
    }
    return s + XlmCellName(row, col);
}

std::wstring XlmFormulaText(const XlmBook& b, const XPtr& f, int sheet) {
    std::wstring o = L"=";
    ToText(b, f, sheet, o);
    return o;
}

XPtr XlmParseText(const XlmBook& b, const std::wstring& text, int sheet, int row, int col) {
    TextParser p(b, text, sheet, row, col);
    return p.Run();
}

void XlmParse(const Bytes& stream, XlmBook& out) {
    out = XlmBook();
    if (!XlmIsBiff8(stream)) return;
    out.biff8 = true;
    const Bytes* s = &stream;
    std::vector<Rec> recs = Records(stream);
    for (size_t i = 0; i < recs.size() && i < 64; i++) {
        if (recs[i].type == 0x002F) {
            out.encrypted = true;
            KeyMaker km;
            std::wstring what;
            if (OpenFilePass(recs[i].d, recs[i].len, L"VelvetSweatshop", km, what)) {
                out.plain = stream;
                DecryptStream(out.plain, km);
                out.decrypted = true;
                out.encryption = what + L", Excel's built-in default password (VelvetSweatshop)";
                s = &out.plain;
                recs = Records(out.plain);
            } else out.encryption = what.empty() ? L"encrypted with a password" : what + L", not the default password";
            break;
        }
        if (recs[i].type == 0x0085) break;
    }
    if (out.encrypted && !out.decrypted) return;

    // workbook globals
    std::vector<uint32_t> bofPos;
    std::vector<std::pair<size_t, int>> nameRecs;          // record index, owner
    size_t i = 1;
    for (; i < recs.size(); i++) {
        const Rec& r = recs[i];
        if (r.type == 0x000A) break;                      // EOF of globals
        if (r.type == 0x0085 && r.len >= 8) {
            XlmSheet sh;
            sh.vis = r.d[4] & 3; sh.type = r.d[5];
            size_t p = 8;
            sh.name = Chars(r.d, r.len, p, r.d[6], r.d[7] & 1);
            bofPos.push_back(U32(r.d));
            out.sheets.push_back(sh);
        } else if (r.type == 0x00FC) ReadSst(recs, i, out.sst);
        else if (r.type == 0x0017 && r.len >= 2) {
            uint16_t n = U16(r.d);
            for (uint16_t k = 0; k < n && 2 + k * 6 + 6 <= r.len; k++) {
                uint16_t first = U16(r.d + 2 + k * 6 + 2);
                out.xti.push_back(first < 0xFFFE ? (int)first : -2);
            }
        } else if (r.type == 0x0018 && r.len >= 15) nameRecs.push_back({ i, 0 });
    }
    // names first (formulas refer to them by index), then their formulas
    for (auto& nr : nameRecs) {
        const Rec& r = recs[nr.first];
        XlmName nm;
        uint16_t opt = U16(r.d);
        nm.hidden = opt & 1; nm.builtin = (opt & 0x20) != 0;
        size_t p = 15;
        uint8_t cch = r.d[3];
        bool high = r.d[14] & 1;
        if (nm.builtin) {
            uint8_t k = p < r.len ? r.d[p] : 0;
            static const wchar_t* bi[] = { L"Consolidate_Area", L"Auto_Open", L"Auto_Close", L"Extract", L"Database", L"Criteria", L"Print_Area",
                                           L"Print_Titles", L"Recorder", L"Data_Form", L"Auto_Activate", L"Auto_Deactivate", L"Sheet_Title", L"_FilterDatabase" };
            nm.name = k < 14 ? bi[k] : L"Builtin_" + std::to_wstring(k);
            p += high ? 2 : 1;
        } else nm.name = Chars(r.d, r.len, p, cch, high);
        out.names.push_back(nm);
    }
    Ptg ptg(out);
    for (size_t k = 0; k < nameRecs.size(); k++) {
        const Rec& r = recs[nameRecs[k].first];
        uint16_t cce = U16(r.d + 4);
        size_t p = 15 + (size_t)r.d[3] * ((r.d[14] & 1) ? 2 : 1);
        if (out.names[k].builtin) p = 15 + ((r.d[14] & 1) ? 2 : 1);
        if (p + cce <= r.len && cce) out.names[k].f = ptg.Parse(r.d + p, cce);
    }

    // sheet substreams
    for (size_t si = 0; si < out.sheets.size(); si++) {
        XlmSheet& sh = out.sheets[si];
        if (bofPos[si] + 8 > s->size() || U16(&(*s)[bofPos[si]]) != 0x0809) continue;
        if (U16(&(*s)[bofPos[si] + 6]) == 0x0040) sh.type = 1;  // the BOF says macro sheet even if BOUNDSHEET does not
        std::vector<Rec> sr = Records(*s, bofPos[si]);
        XlmCell* pending = nullptr;                    // formula waiting for its STRING result
        for (size_t k = 1; k < sr.size(); k++) {
            const Rec& r = sr[k];
            if (r.type == 0x000A || r.type == 0x0809) break;
            if (r.len < 6 && r.type != 0x0207) continue;
            auto put = [&](int row, int col) -> XlmCell& { XlmCell& c = sh.cells[{ col, row }]; c.row = row; c.col = col; return c; };
            switch (r.type) {
            case 0x0006: {
                if (r.len < 22) break;
                XlmCell& c = put(U16(r.d), U16(r.d + 2));
                c.formula = true;
                uint16_t cce = U16(r.d + 20);
                c.f = 22 + (size_t)cce <= r.len ? ptg.Parse(r.d + 22, cce) : Bad(L"truncated");
                const uint8_t* v = r.d + 6;
                pending = nullptr;
                if (U16(v + 6) == 0xFFFF) {
                    if (v[0] == 0) pending = &c;
                    else if (v[0] == 1) { c.hasValue = true; c.text = v[2] ? L"TRUE" : L"FALSE"; }
                    else if (v[0] == 3) { c.hasValue = true; }
                } else { c.hasValue = true; c.isNum = true; c.num = F64(v); c.text = NumText(c.num); }
                sh.formulas++;
                break;
            }
            case 0x0207:
                if (pending && r.len >= 3) { size_t p = 3; pending->text = Chars(r.d, r.len, p, U16(r.d), r.d[2] & 1); pending->hasValue = true; }
                pending = nullptr;
                break;
            case 0x00FD: if (r.len >= 10) { uint32_t ix = U32(r.d + 6); XlmCell& c = put(U16(r.d), U16(r.d + 2)); c.hasValue = true; c.text = ix < out.sst.size() ? out.sst[ix] : L""; } break;
            case 0x0204: if (r.len >= 9) { size_t p = 9; XlmCell& c = put(U16(r.d), U16(r.d + 2)); c.hasValue = true; c.text = Chars(r.d, r.len, p, U16(r.d + 6), r.d[8] & 1); } break;
            case 0x0203: if (r.len >= 14) { XlmCell& c = put(U16(r.d), U16(r.d + 2)); c.hasValue = c.isNum = true; c.num = F64(r.d + 6); c.text = NumText(c.num); } break;
            case 0x027E: if (r.len >= 10) { XlmCell& c = put(U16(r.d), U16(r.d + 2)); c.hasValue = c.isNum = true; c.num = Rk(U32(r.d + 6)); c.text = NumText(c.num); } break;
            case 0x00BD: {
                if (r.len < 6) break;
                int row = U16(r.d), col = U16(r.d + 2);
                for (size_t p = 4; p + 6 + 2 <= r.len; p += 6, col++) {
                    XlmCell& c = put(row, col); c.hasValue = c.isNum = true; c.num = Rk(U32(r.d + p + 2)); c.text = NumText(c.num);
                }
                break;
            }
            case 0x0205: if (r.len >= 8) { XlmCell& c = put(U16(r.d), U16(r.d + 2)); c.hasValue = true; c.text = r.d[7] ? L"#ERROR" : (r.d[6] ? L"TRUE" : L"FALSE"); } break;
            default: break;
            }
        }
    }
}

std::wstring XlmListing(XlmBook& b, int si) {
    XlmSheet& sh = b.sheets[si];
    sh.lines.clear();
    std::wstring o;
    auto remark = [&](const std::wstring& t) { o += L"' " + t + L"\n"; sh.lines.push_back({ -1, -1 }); };
    remark(std::wstring(sh.type == 1 ? L"Excel 4.0 macro sheet" : L"Worksheet") + L" \"" + sh.name + L"\" (" + XlmVisibility(sh.vis) + L")");
    for (auto& n : b.names) {
        if (!n.f || !XlmIsAutoName(n.name) || !(n.f->k == XNode::REF || n.f->k == XNode::AREA) || n.f->sheet != si) continue;
        remark(L"Runs automatically when the workbook opens: " + n.name + L" -> " + XlmCellName(n.f->row, n.f->col));
    }
    remark(L"One cell per line: address, then its formula or value. A macro runs down a column from its start cell.");
    o += L"\n"; sh.lines.push_back({ -1, -1 });
    int lastCol = -1;
    for (auto& kv : sh.cells) {
        const XlmCell& c = kv.second;
        if (!c.formula && (!c.hasValue || c.text.empty())) continue;
        if (lastCol >= 0 && c.col != lastCol) { o += L"\n"; sh.lines.push_back({ -1, -1 }); }
        lastCol = c.col;
        std::wstring a = XlmCellName(c.row, c.col);
        a.append(a.size() < 8 ? 8 - a.size() : 1, L' ');
        if (c.formula) a += XlmFormulaText(b, c.f, si);
        else a += c.isNum ? c.text : Quote(c.text);
        o += a + L"\n";
        sh.lines.push_back({ c.col, c.row });
    }
    return o;
}

std::wstring XlmFunctionHelp(const std::wstring& f) {
    static const struct { const wchar_t* n; const wchar_t* h; } kHelp[] = {
        { L"EXEC", L"Runs a program or command" },
        { L"CALL", L"Calls a function inside a Windows DLL directly" },
        { L"REGISTER", L"Makes a Windows DLL function callable from formulas" },
        { L"REGISTER.ID", L"Looks up a Windows DLL function so it can be called" },
        { L"FORMULA", L"Writes a formula or value into a cell - code that writes more code" },
        { L"FORMULA.FILL", L"Writes a formula or value into cells - code that writes more code" },
        { L"FORMULA.ARRAY", L"Writes an array formula into cells" },
        { L"GOTO", L"Jumps to another cell and continues the macro there" },
        { L"HALT", L"Stops the macro" },
        { L"RETURN", L"Ends this macro and goes back to the caller" },
        { L"RUN", L"Runs the macro that starts at another cell" },
        { L"IF", L"Checks a condition and picks what to do" },
        { L"WHILE", L"Repeats the following lines while a condition is true" },
        { L"FOR", L"Repeats the following lines a number of times" },
        { L"NEXT", L"End of a WHILE / FOR loop" },
        { L"SET.NAME", L"Stores a value in a name (like a variable)" },
        { L"DEFINE.NAME", L"Creates a name (like a variable)" },
        { L"SET.VALUE", L"Changes the value of a cell" },
        { L"ALERT", L"Shows a message box (often a fake error)" },
        { L"CHAR", L"Builds a character from its code (hides text)" },
        { L"GET.WORKSPACE", L"Reads facts about Excel and the computer (often to detect analysis sandboxes)" },
        { L"GET.WINDOW", L"Reads window settings (sometimes to detect analysis sandboxes)" },
        { L"GET.DOCUMENT", L"Reads facts about the workbook" },
        { L"GET.CELL", L"Reads cell formatting (sometimes to hide data or detect sandboxes)" },
        { L"WAIT", L"Pauses the macro" },
        { L"NOW", L"Current date and time" },
        { L"FOPEN", L"Opens or creates a file" },
        { L"FWRITE", L"Writes text into a file" },
        { L"FWRITELN", L"Writes a line of text into a file" },
        { L"FCLOSE", L"Closes a file" },
        { L"FILE.DELETE", L"Deletes a file" },
        { L"WORKBOOK.HIDE", L"Hides a sheet" },
        { L"WORKBOOK.UNHIDE", L"Shows a hidden sheet" },
        { L"ERROR", L"Turns Excel's macro error messages on or off" },
        { L"ECHO", L"Turns screen updating on or off" },
        { L"CLOSE", L"Closes the workbook" },
        { L"QUIT", L"Closes Excel" },
        { L"ON.TIME", L"Schedules a macro to run later" },
        { L"EXECUTE", L"Sends a command to another program (DDE)" },
        { L"INITIATE", L"Opens a DDE channel to another program" },
        { L"EVALUATE", L"Runs text as a formula" },
        { L"INDIRECT", L"Uses a cell address that is built from text" },
        { L"MID", L"Takes part of a text" },
        { L"CONCATENATE", L"Joins texts" },
        { L"APP.MAXIMIZE", L"Maximizes the Excel window" },
        { L"MESSAGE", L"Shows a message in the status bar" },
        { L"SAVE", L"Saves the workbook" },
        { L"WORKBOOK.ACTIVATE", L"Switches to another sheet" },
        { L"SELECT", L"Selects cells" },
        { L"RANDBETWEEN", L"Random number" },
    };
    for (auto& h : kHelp) if (f == h.n) return h.h;
    return L"";
}
