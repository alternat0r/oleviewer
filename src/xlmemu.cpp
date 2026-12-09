// xlmemu.cpp - static evaluation of Excel 4.0 macros. Nothing is run: text and number functions are
// computed, commands (EXEC, CALL, FORMULA, FOPEN, ...) are only recorded. A step budget ends every loop.
#define NOMINMAX
#include <windows.h>
#include "deobf.h"
#include "xlm.h"
#include <cwctype>
#include <cmath>
#include <set>
#include <algorithm>

namespace {

struct XV {
    enum K { UNK, EMPTY, NUM, STR, BOOL, ERR, REF } k = EMPTY;
    double n = 0; std::wstring s; int pieces = 0;
    int sheet = 0, row = 0, col = 0;
};
XV Unk() { XV v; v.k = XV::UNK; return v; }
XV Num(double d) { XV v; v.k = XV::NUM; v.n = d; return v; }
XV Str(const std::wstring& s, int p = 0) { XV v; v.k = XV::STR; v.s = s; v.pieces = p; return v; }
XV Bool(bool b) { XV v; v.k = XV::BOOL; v.n = b; return v; }
XV Ref(int sh, int r, int c) { XV v; v.k = XV::REF; v.sheet = sh; v.row = r; v.col = c; return v; }

std::wstring NumText(double d) {
    wchar_t b[64];
    if (d == std::floor(d) && std::fabs(d) < 1e15) swprintf(b, 64, L"%.0f", d); else swprintf(b, 64, L"%.15g", d);
    return b;
}
bool ToStr(const XV& v, std::wstring& s) {
    switch (v.k) {
    case XV::STR: case XV::ERR: s = v.s; return true;
    case XV::EMPTY: s.clear(); return true;
    case XV::NUM: s = NumText(v.n); return true;
    case XV::BOOL: s = v.n ? L"TRUE" : L"FALSE"; return true;
    default: return false;
    }
}
bool ToNum(const XV& v, double& d) {
    if (v.k == XV::NUM || v.k == XV::BOOL) { d = v.n; return true; }
    if (v.k == XV::EMPTY) { d = 0; return true; }
    if (v.k == XV::STR) {
        if (v.s.empty()) return false;
        wchar_t* e = nullptr; d = wcstod(v.s.c_str(), &e);
        while (e && *e == L' ') e++;
        return e && !*e;
    }
    return false;
}
std::wstring Upper(std::wstring s) { for (auto& c : s) c = (wchar_t)towupper(c); return s; }
std::wstring Lower(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }

std::wstring Shown(const std::wstring& s, size_t max) {
    std::wstring r = L"\"";
    for (size_t i = 0; i < s.size() && r.size() < max; i++) {
        wchar_t c = s[i];
        if (c == L'\r') r += L"\\r"; else if (c == L'\n') r += L"\\n"; else if (c < 32) r += L'.'; else r += c;
    }
    if (r.size() >= max) r += L"...";
    r += L"\"";
    if (s.size() > max) r += L" (" + std::to_wstring(s.size()) + L" chars)";
    return r;
}

struct Key {
    int sh, row, col;
    bool operator<(const Key& o) const { return sh != o.sh ? sh < o.sh : col != o.col ? col < o.col : row < o.row; }
    bool operator==(const Key& o) const { return sh == o.sh && row == o.row && col == o.col; }
};

enum Flow { F_NEXT, F_JUMP, F_STOP, F_RETURN };

bool IsStop(const std::wstring& f) { return f == L"HALT" || f == L"QUIT" || f == L"CLOSE" || f == L"FILE.CLOSE" || f == L"RETURN" || f == L"CLOSE.ALL"; }
bool HasStop(const XPtr& x) {
    if (!x) return false;
    if (x->k == XNode::FUNC && IsStop(x->s)) return true;
    for (auto& a : x->a) if (HasStop(a)) return true;
    return false;
}

class Emu {
public:
    const XlmBook& B;
    Deobf& out;
    std::map<int, int> sheetNode;                    // sheet -> NK_XLM node id
    std::map<Key, size_t> lineOf;                    // cell -> listing line
    std::map<Key, XlmCell> written;
    std::map<Key, Key> writer;                       // written cell -> cell whose formula wrote it
    std::map<Key, XV> results;
    std::map<std::wstring, XV> names;                // SET.NAME / DEFINE.NAME (lower case)
    std::map<std::wstring, std::pair<std::wstring, std::wstring>> reg;   // REGISTER alias -> dll, function
    struct File { std::wstring path, data; };
    std::map<int, File> files;
    std::map<Key, std::vector<std::wstring>> dyn;    // notes from the run
    std::map<Key, int> runs;
    std::set<Key> executed;
    long budget = 200000;
    int depth = 0, derefDepth = 0, nextFile = 1;
    bool pureOnly = false;
    Flow flow = F_NEXT;
    Key jump{ 0, 0, 0 };
    struct Loop { int row; bool isFor; std::wstring var; double end, step; };

    Emu(const XlmBook& b, Deobf& o) : B(b), out(o) {}

    // ---- cells
    const XlmCell* CellAt(const Key& k) const {
        auto w = written.find(k);
        if (w != written.end()) return &w->second;
        if (k.sh < 0 || k.sh >= (int)B.sheets.size()) return nullptr;
        auto c = B.sheets[k.sh].cells.find({ k.col, k.row });
        return c == B.sheets[k.sh].cells.end() ? nullptr : &c->second;
    }
    bool MoreBelow(const Key& k) const {
        if (k.sh < 0 || k.sh >= (int)B.sheets.size()) return false;
        const auto& cells = B.sheets[k.sh].cells;
        for (auto it = cells.upper_bound({ k.col, k.row }); it != cells.end() && it->first.first == k.col; ++it) if (it->second.formula) return true;
        for (auto it = written.upper_bound(k); it != written.end() && it->first.sh == k.sh && it->first.col == k.col; ++it) if (it->second.formula) return true;
        return false;
    }
    std::wstring Name(const Key& k) const { return XlmRef(B, k.sh, k.row, k.col, -1); }
    void Note(const Key& k, const std::wstring& t) {
        auto& v = dyn[k];
        if (std::find(v.begin(), v.end(), t) == v.end() && v.size() < 6) v.push_back(t);
    }
    // listing line for a cell, or for the cell that wrote it
    bool LineFor(Key k, int& node, size_t& line) const {
        for (int i = 0; i < 8; i++) {
            auto l = lineOf.find(k);
            auto n = sheetNode.find(k.sh);
            if (l != lineOf.end() && n != sheetNode.end()) { node = n->second; line = l->second; return true; }
            auto w = writer.find(k);
            if (w == writer.end()) return false;
            k = w->second;
        }
        return false;
    }

    // ---- values
    XV Deref(const Key& k) {
        auto r = results.find(k);
        if (r != results.end()) return r->second;
        const XlmCell* c = CellAt(k);
        if (!c) return XV();
        if (!c->formula) return c->isNum ? Num(c->num) : Str(c->text, 1);
        if (!written.count(k) && c->hasValue) return c->isNum ? Num(c->num) : Str(c->text, 1);
        if (derefDepth > 20) return Unk();
        derefDepth++;
        bool p0 = pureOnly; pureOnly = true;
        XV v = Eval(c->f, k);
        pureOnly = p0; derefDepth--;
        return v;
    }
    XV Val(const XV& v) { return v.k == XV::REF ? Deref({ v.sheet, v.row, v.col }) : v; }

    XV RefOf(const XPtr& x, const Key& at) {
        if (!x) return Unk();
        if (x->k == XNode::REF || x->k == XNode::AREA) return Ref(x->sheet == -1 ? at.sh : x->sheet, x->row, x->col);
        if (x->k == XNode::NAME) {
            auto n = names.find(Lower(x->s));
            if (n != names.end()) return n->second;
            for (auto& d : B.names) if (!_wcsicmp(d.name.c_str(), x->s.c_str()) && d.f && (d.f->k == XNode::REF || d.f->k == XNode::AREA))
                return Ref(d.f->sheet < 0 ? at.sh : d.f->sheet, d.f->row, d.f->col);
            return Unk();
        }
        XV v = Eval(x, at);
        if (v.k == XV::REF) return v;
        if (v.k == XV::STR) {                                     // text address, e.g. from INDIRECT
            XPtr p = XlmParseText(B, v.s, at.sh, at.row, at.col);
            if (p && (p->k == XNode::REF || p->k == XNode::AREA)) return Ref(p->sheet == -1 ? at.sh : p->sheet, p->row, p->col);
        }
        return Unk();
    }

    XV Eval(const XPtr& x, const Key& at) {
        if (!x || --budget < 0) return Unk();
        switch (x->k) {
        case XNode::NUM: return Num(x->n);
        case XNode::STR: return Str(x->s, 1);
        case XNode::BOOL: return Bool(x->n != 0);
        case XNode::ERR: { XV v; v.k = XV::ERR; v.s = x->s; return v; }
        case XNode::MISS: return XV();
        case XNode::REF: case XNode::AREA: return Deref({ x->sheet == -1 ? at.sh : x->sheet, x->row, x->col });
        case XNode::NAME: {
            auto n = names.find(Lower(x->s));
            if (n != names.end()) return Val(n->second);
            for (auto& d : B.names)
                if (!_wcsicmp(d.name.c_str(), x->s.c_str()) && d.f) {
                    if (d.f->k == XNode::REF || d.f->k == XNode::AREA) return Deref({ d.f->sheet < 0 ? at.sh : d.f->sheet, d.f->row, d.f->col });
                    if (derefDepth > 20) return Unk();
                    derefDepth++; XV v = Eval(d.f, at); derefDepth--;
                    return v;
                }
            return Unk();
        }
        case XNode::PAREN: return Eval(x->a[0], at);
        case XNode::NEG: { XV v = Eval(x->a[0], at); double d; return ToNum(v, d) ? Num(-d) : Unk(); }
        case XNode::PCT: { XV v = Eval(x->a[0], at); double d; return ToNum(v, d) ? Num(d / 100) : Unk(); }
        case XNode::BIN: return Binary(x, at);
        case XNode::FUNC: return Call(x, at);
        default: return Unk();
        }
    }

    XV Binary(const XPtr& x, const Key& at) {
        XV a = Eval(x->a[0], at), b = Eval(x->a[1], at);
        const std::wstring& o = x->s;
        if (a.k == XV::UNK || b.k == XV::UNK) return Unk();
        if (o == L"&") { std::wstring p, q; return ToStr(a, p) && ToStr(b, q) ? Str(p + q, a.pieces + b.pieces) : Unk(); }
        double p, q;
        if (o == L"+" || o == L"-" || o == L"*" || o == L"/" || o == L"^") {
            if (!ToNum(a, p) || !ToNum(b, q)) return Unk();
            if (o == L"+") return Num(p + q);
            if (o == L"-") return Num(p - q);
            if (o == L"*") return Num(p * q);
            if (o == L"/") return q ? Num(p / q) : Unk();
            return Num(std::pow(p, q));
        }
        int c;
        if (ToNum(a, p) && ToNum(b, q) && a.k != XV::STR && b.k != XV::STR) c = p < q ? -1 : p > q;
        else { std::wstring s, t; ToStr(a, s); ToStr(b, t); c = _wcsicmp(s.c_str(), t.c_str()); c = c < 0 ? -1 : c > 0; }
        if (o == L"=") return Bool(c == 0);
        if (o == L"<>") return Bool(c != 0);
        if (o == L"<") return Bool(c < 0);
        if (o == L">") return Bool(c > 0);
        if (o == L"<=") return Bool(c <= 0);
        if (o == L">=") return Bool(c >= 0);
        return Unk();
    }

    // ---- recorded actions
    void Sink(const std::wstring& sink, const std::wstring& text, int pieces, const Key& at, const std::wstring& note) {
        int node; size_t line;
        Note(at, note);
        if (!LineFor(at, node, line)) { if (sheetNode.empty()) return; node = sheetNode.begin()->second; line = 0; }
        for (auto& c : out.chains) if (c.module == node && c.layers[0].text == text) return;
        DecodedChain ch;
        ch.module = node; ch.line = (int)line + 1; ch.proc = Name(at); ch.sink = sink; ch.pieces = pieces;
        ch.layers.push_back({ L"Excel 4.0 formula evaluated (CHAR(), & joins, cell references and names resolved)", text });
        PeelChain(ch);
        out.chains.push_back(ch);
    }
    void Strings(const Key& at, const std::wstring& value) {
        int node; size_t line;
        if (!LineFor(at, node, line)) return;
        for (auto& s : out.strings) if (s.module == node && s.value == value) return;
        out.strings.push_back({ node, (int)line + 1, value });
    }
    void Write(const Key& at, const XV& target, const XV& v, const wchar_t* how) {
        if (target.k != XV::REF) return;
        Key k{ target.sheet, target.row, target.col };
        XlmCell c; c.row = k.row; c.col = k.col;
        std::wstring s;
        if (!ToStr(v, s)) { Note(at, std::wstring(how) + L" an unknown value into " + Name(k)); return; }
        if (!s.empty() && s[0] == L'=') {
            XPtr f = XlmParseText(B, s, k.sh, k.row, k.col);
            if (f) { c.formula = true; c.f = f; }
            else { c.hasValue = true; c.text = s; }
            Note(at, std::wstring(how) + L" the formula " + Shown(s, 80) + L" into " + Name(k) + L" (new code)");
            Strings(at, L"Formula written to " + Name(k) + L": " + s);
        } else {
            double d;
            c.hasValue = true;
            if (v.k == XV::NUM && ToNum(v, d)) { c.isNum = true; c.num = d; }
            c.text = s;
            Note(at, std::wstring(how) + L" " + Shown(s, 60) + L" into " + Name(k));
        }
        written[k] = c;
        writer[k] = at;
        results.erase(k);
    }

    // ---- functions
    XV Call(const XPtr& x, const Key& at) {
        const std::wstring& f = x->s;
        size_t n = x->a.size();
        auto A = [&](size_t i) { return i < n ? Eval(x->a[i], at) : XV(); };
        auto S = [&](size_t i, std::wstring& s) { XV v = A(i); return ToStr(v, s) && v.k != XV::UNK; };
        auto N = [&](size_t i, double& d) { return ToNum(A(i), d); };
        std::wstring s, t; double d = 0, e = 0;
        // text
        if (f == L"CHAR") { if (!N(0, d) || d < 1 || d > 65535) return Unk(); return Str(std::wstring(1, (wchar_t)(int)d), 1); }
        if (f == L"CODE") { if (!S(0, s) || s.empty()) return Unk(); return Num(s[0]); }
        if (f == L"LEN") { if (!S(0, s)) return Unk(); return Num((double)s.size()); }
        if (f == L"MID") {
            XV v = A(0); if (!ToStr(v, s) || !N(1, d) || !N(2, e) || d < 1 || e < 0) return Unk();
            size_t st = (size_t)d - 1;
            return Str(st >= s.size() ? L"" : s.substr(st, (size_t)e), v.pieces);
        }
        if (f == L"LEFT" || f == L"RIGHT") {
            XV v = A(0); if (!ToStr(v, s)) return Unk();
            if (n > 1 && !N(1, d)) return Unk(); if (n < 2) d = 1;
            size_t k = std::min(s.size(), (size_t)std::max(0.0, d));
            return Str(f == L"LEFT" ? s.substr(0, k) : s.substr(s.size() - k), v.pieces);
        }
        if (f == L"CONCATENATE") {
            std::wstring r; int p = 0;
            for (size_t i = 0; i < n; i++) { XV v = A(i); if (!ToStr(v, s)) return Unk(); r += s; p += v.pieces; }
            return Str(r, p);
        }
        if (f == L"SUBSTITUTE") {
            XV v = A(0); if (!ToStr(v, s) || !S(1, t)) return Unk();
            std::wstring w; if (!S(2, w)) return Unk();
            if (t.empty()) return Str(s, v.pieces);
            std::wstring r; for (size_t p = 0;;) { size_t q = s.find(t, p); if (q == std::wstring::npos) { r += s.substr(p); break; } r += s.substr(p, q - p) + w; p = q + t.size(); }
            return Str(r, v.pieces);
        }
        if (f == L"REPLACE") {
            XV v = A(0); std::wstring w; if (!ToStr(v, s) || !N(1, d) || !N(2, e) || !S(3, w) || d < 1) return Unk();
            size_t st = std::min(s.size(), (size_t)d - 1);
            return Str(s.substr(0, st) + w + s.substr(std::min(s.size(), st + (size_t)e)), v.pieces);
        }
        if (f == L"FIND" || f == L"SEARCH") {
            if (!S(0, t) || !S(1, s)) return Unk();
            double st = 1; if (n > 2 && !N(2, st)) return Unk();
            if (f == L"SEARCH") { s = Lower(s); t = Lower(t); }
            size_t p = s.find(t, (size_t)std::max(0.0, st - 1));
            if (p == std::wstring::npos) { XV v; v.k = XV::ERR; v.s = L"#VALUE!"; return v; }
            return Num((double)p + 1);
        }
        if (f == L"TRIM") { if (!S(0, s)) return Unk(); size_t a = s.find_first_not_of(L' '), b = s.find_last_not_of(L' '); return Str(a == std::wstring::npos ? L"" : s.substr(a, b - a + 1)); }
        if (f == L"UPPER" || f == L"LOWER") { XV v = A(0); if (!ToStr(v, s)) return Unk(); return Str(f == L"UPPER" ? Upper(s) : Lower(s), v.pieces); }
        if (f == L"REPT") { if (!S(0, s) || !N(1, d) || d < 0 || d * s.size() > 100000) return Unk(); std::wstring r; for (int i = 0; i < (int)d; i++) r += s; return Str(r); }
        if (f == L"T") { XV v = A(0); return v.k == XV::STR ? v : (v.k == XV::UNK ? Unk() : Str(L"")); }
        if (f == L"TEXT") { if (!S(0, s)) return Unk(); return Str(s); }
        if (f == L"VALUE" || f == L"N") { XV v = A(0); if (!ToNum(v, d)) return f == L"N" ? Num(0) : Unk(); return Num(d); }
        if (f == L"EXACT") { if (!S(0, s) || !S(1, t)) return Unk(); return Bool(s == t); }
        // numbers / logic
        if (f == L"INT") { if (!N(0, d)) return Unk(); return Num(std::floor(d)); }
        if (f == L"TRUNC") { if (!N(0, d)) return Unk(); return Num(std::trunc(d)); }
        if (f == L"ABS") { if (!N(0, d)) return Unk(); return Num(std::fabs(d)); }
        if (f == L"ROUND" || f == L"ROUNDUP" || f == L"ROUNDDOWN") { if (!N(0, d)) return Unk(); if (n > 1 && !N(1, e)) return Unk(); double m = std::pow(10.0, e); return Num((f == L"ROUND" ? std::round(d * m) : f == L"ROUNDUP" ? std::ceil(d * m) : std::floor(d * m)) / m); }
        if (f == L"MOD") { if (!N(0, d) || !N(1, e) || !e) return Unk(); return Num(d - e * std::floor(d / e)); }
        if (f == L"SUM" || f == L"PRODUCT") { double r = f == L"SUM" ? 0 : 1; for (size_t i = 0; i < n; i++) { if (!N(i, d)) return Unk(); r = f == L"SUM" ? r + d : r * d; } return Num(r); }
        if (f == L"AND" || f == L"OR") { bool r = f == L"AND"; for (size_t i = 0; i < n; i++) { if (!N(i, d)) return Unk(); r = f == L"AND" ? (r && d != 0) : (r || d != 0); } return Bool(r); }
        if (f == L"NOT") { if (!N(0, d)) return Unk(); return Bool(d == 0); }
        if (f == L"TRUE" || f == L"FALSE") return Bool(f == L"TRUE");
        if (f == L"ISNUMBER") { XV v = A(0); if (v.k == XV::UNK) return Unk(); return Bool(v.k == XV::NUM); }
        if (f == L"ISTEXT") { XV v = A(0); if (v.k == XV::UNK) return Unk(); return Bool(v.k == XV::STR); }
        if (f == L"ISBLANK") { XV v = A(0); if (v.k == XV::UNK) return Unk(); return Bool(v.k == XV::EMPTY); }
        if (f == L"ISERROR" || f == L"ISERR" || f == L"ISNA") { XV v = A(0); if (v.k == XV::UNK) return Unk(); return Bool(v.k == XV::ERR); }
        if (f == L"IF") {
            XV c = A(0);
            if (!ToNum(c, d)) return Unk();
            return d != 0 ? A(1) : (n > 2 ? A(2) : Bool(false));
        }
        if (f == L"ROW" || f == L"COLUMN") { XV r = n ? RefOf(x->a[0], at) : Ref(at.sh, at.row, at.col); if (r.k != XV::REF) return Unk(); return Num((f == L"ROW" ? r.row : r.col) + 1.0); }
        if (f == L"NOW") return Num(45292.5);
        if (f == L"TODAY") return Num(45292);
        if (f == L"RAND") return Num(0.5);
        if (f == L"RANDBETWEEN") { if (!N(0, d)) return Unk(); return Num(d); }
        // environment questions (anti-sandbox checks): answers of an ordinary desktop
        if (f == L"GET.WORKSPACE") {
            if (!N(0, d)) return Unk();
            switch ((int)d) {
            case 1: return Str(L"Windows (64-bit) NT 10.00");
            case 2: return Str(L"16.0");
            case 13: return Num(1920);
            case 14: return Num(1050);
            case 19: case 42: return Bool(true);
            case 31: return Bool(false);
            case 23: return Str(L"C:\\Users\\User\\AppData\\Roaming\\Microsoft\\Excel\\XLSTART");
            case 26: return Str(L"User");
            default: return Unk();
            }
        }
        if (f == L"GET.WINDOW") { if (!N(0, d)) return Unk(); if (d == 7) return Bool(false); if (d == 20) return Bool(true); if (d == 23) return Num(3); return Unk(); }
        if (f == L"GET.DOCUMENT") { if (!N(0, d)) return Unk(); if (d == 88) return Str(L"Book1.xls"); if (d == 76) return Str(L"[Book1.xls]" + B.sheets[at.sh].name); if (d == 2) return Str(L"C:\\Users\\User\\Documents"); return Unk(); }
        if (f == L"GET.CELL") { if (!N(0, d)) return Unk(); if (d == 17) return Num(15); if (d == 19) return Num(11); if (d == 24) return Num(1); return Unk(); }
        if (f == L"INDIRECT") { XV r = RefOf(x, at); return r.k == XV::REF ? Deref({ r.sheet, r.row, r.col }) : Unk(); }
        if (f == L"EVALUATE") {
            if (!S(0, s)) return Unk();
            XPtr p = XlmParseText(B, s, at.sh, at.row, at.col);
            return p ? Eval(p, at) : Unk();
        }
        if (pureOnly) return Unk();
        // commands: recorded, never performed
        if (f == L"EXEC") {
            XV v = A(0);
            if (!ToStr(v, s) || v.k == XV::UNK) { Note(at, L"Runs a program built while running (could not be decoded)"); return Unk(); }
            Sink(L"EXEC", s, v.pieces, at, L"Runs " + Shown(s, 90));
            return Num(1);
        }
        if (f == L"CALL" || reg.count(Lower(f))) {
            std::wstring dll, fn;
            size_t first;
            if (f == L"CALL") { if (!S(0, dll) || !S(1, fn)) { Note(at, L"Calls a Windows function that could not be decoded"); return Unk(); } first = 3; }
            else { dll = reg[Lower(f)].first; fn = reg[Lower(f)].second; first = 0; }
            std::wstring call = dll + L"!" + fn + L"(";
            int pieces = 0;
            for (size_t i = first; i < n; i++) {
                XV v = A(i);
                if (i > first) call += L", ";
                if (v.k == XV::STR) call += L"\"" + v.s + L"\""; else if (ToStr(v, s) && v.k != XV::UNK) call += s; else call += L"?";
                pieces += v.pieces;
            }
            call += L")";
            Sink(L"CALL " + fn, call, pieces, at, L"Calls the Windows function " + fn + L" in " + dll);
            return Num(0);
        }
        if (f == L"REGISTER") {
            std::wstring dll, fn, alias;
            if (S(0, dll) && S(1, fn)) {
                if (n > 3 && S(3, alias) && !alias.empty()) reg[Lower(alias)] = { dll, fn };
                Note(at, L"Prepares the Windows function " + fn + L" in " + dll + (alias.empty() ? L"" : L" under the name " + alias));
            }
            return Num(1);
        }
        if (f == L"FORMULA" || f == L"FORMULA.FILL" || f == L"FORMULA.ARRAY") {
            if (n < 2) return Bool(true);
            Write(at, RefOf(x->a[1], at), A(0), L"Writes");
            return Bool(true);
        }
        if (f == L"SET.VALUE") { if (n >= 2) Write(at, RefOf(x->a[0], at), A(1), L"Puts"); return Bool(true); }
        if (f == L"SET.NAME" || f == L"DEFINE.NAME") {
            std::wstring nm;
            if (n && x->a[0]->k == XNode::NAME) nm = x->a[0]->s; else if (!S(0, nm)) return Unk();
            XV v = n > 1 ? ((x->a[1]->k == XNode::REF || x->a[1]->k == XNode::AREA) ? RefOf(x->a[1], at) : A(1)) : XV();
            names[Lower(nm)] = v;
            if (v.k == XV::STR) Note(at, L"Sets " + nm + L" to " + Shown(v.s, 70));
            return Bool(true);
        }
        if (f == L"FOPEN") {
            if (!S(0, s)) return Unk();
            int h = nextFile++;
            files[h] = { s, L"" };
            Note(at, L"Opens or creates the file " + Shown(s, 70));
            return Num(h);
        }
        if (f == L"FWRITE" || f == L"FWRITELN") {
            if (!N(0, d) || !files.count((int)d)) return Unk();
            XV v = A(1); if (!ToStr(v, s)) s = L"?";
            files[(int)d].data += s + (f == L"FWRITELN" ? L"\r\n" : L"");
            return Num((double)s.size());
        }
        if (f == L"FCLOSE") {
            if (!N(0, d) || !files.count((int)d)) return Unk();
            File& fl = files[(int)d];
            Strings(at, L"File written: " + fl.path + L"\n" + fl.data);
            Note(at, L"Saves the file " + Shown(fl.path, 70));
            files.erase((int)d);
            return Bool(true);
        }
        static const wchar_t* noop[] = { L"ALERT", L"ECHO", L"WAIT", L"ERROR", L"BEEP", L"MESSAGE", L"SELECT", L"APP.MAXIMIZE", L"APP.MINIMIZE",
            L"APP.RESTORE", L"WORKBOOK.HIDE", L"WORKBOOK.UNHIDE", L"WORKBOOK.ACTIVATE", L"WORKBOOK.SELECT", L"CANCEL.KEY", L"DISPLAY",
            L"PAGE.SETUP", L"ON.TIME", L"ON.KEY", L"FILE.DELETE", L"SAVE", L"SAVE.AS", L"WINDOW.MINIMIZE", L"WINDOW.MAXIMIZE", L"HIDE", L"UNHIDE",
            L"CALCULATE.NOW", L"FORMAT.NUMBER", L"FONT", L"COLUMN.WIDTH", L"ROW.HEIGHT", L"CLEAR", nullptr };
        for (int i = 0; noop[i]; i++) if (f == noop[i]) return Bool(true);
        return Unk();
    }

    // ---- statements
    XV Exec(const XPtr& x, const Key& at) {
        if (!x) return Unk();
        if (x->k == XNode::FUNC) {
            const std::wstring& f = x->s;
            if (f == L"GOTO" && !x->a.empty()) {
                XV r = RefOf(x->a[0], at);
                if (r.k == XV::REF) { flow = F_JUMP; jump = { r.sheet, r.row, r.col }; Note(at, L"Jumps to " + Name(jump)); }
                else { flow = F_STOP; Note(at, L"Jumps to a cell that could not be worked out - emulation stops here"); }
                return Bool(true);
            }
            if (IsStop(f)) { flow = f == L"RETURN" ? F_RETURN : F_STOP; return Bool(true); }
            if (f == L"RUN" && !x->a.empty()) {
                XV r = RefOf(x->a[0], at);
                if (r.k != XV::REF || depth > 20) return Unk();
                Key k{ r.sheet, r.row, r.col };
                Note(at, L"Runs the macro at " + Name(k));
                depth++;
                Flow fr = Run(k);
                depth--;
                flow = fr == F_STOP ? F_STOP : F_NEXT;
                return Bool(true);
            }
            if (f == L"IF" && x->a.size() >= 2) {
                XV c = Eval(x->a[0], at);
                double d;
                int pick;
                if (ToNum(c, d)) { pick = d != 0 ? 1 : 2; Note(at, std::wstring(L"Condition is ") + (d != 0 ? L"TRUE" : L"FALSE")); }
                else {                                            // unknown: follow the branch that keeps the macro going
                    pick = HasStop(x->a[1]) && !(x->a.size() > 2 && HasStop(x->a[2])) ? 2 : 1;
                    Note(at, L"Condition could not be worked out - following the branch that continues");
                }
                if (pick >= (int)x->a.size()) return Bool(false);
                return Exec(x->a[pick], at);
            }
        }
        return Eval(x, at);
    }

    static std::wstring Top(const XlmCell* c) { return c && c->formula && c->f && c->f->k == XNode::FUNC ? c->f->s : L""; }

    // Skips forward in the column to the matching statement (for WHILE/FOR -> NEXT, IF -> ELSE/END.IF).
    int SkipTo(const Key& from, bool toNext, bool stopAtElse) {
        int nest = 0;
        for (int r = from.row + 1; r < from.row + 5000; r++) {
            const XlmCell* c = CellAt({ from.sh, r, from.col });
            std::wstring t = Top(c);
            if (!c && !MoreBelow({ from.sh, r, from.col })) return -1;
            bool open = toNext ? (t == L"WHILE" || t == L"FOR" || t == L"FOR.CELL") : (t == L"IF" && c->f->a.size() == 1);
            bool close = toNext ? t == L"NEXT" : t == L"END.IF";
            if (open) nest++;
            else if (close) { if (!nest) return r; nest--; }
            else if (!toNext && stopAtElse && !nest && (t == L"ELSE" || t == L"ELSE.IF")) return r;
        }
        return -1;
    }

    Flow Run(Key pc) {
        std::vector<Loop> loops;
        while (budget > 0) {
            const XlmCell* c = CellAt(pc);
            if (!c || !c->formula) {
                if (!MoreBelow(pc)) return F_NEXT;
                pc.row++; budget--; continue;
            }
            if (++runs[pc] > 2000) return F_STOP;
            executed.insert(pc);
            flow = F_NEXT;
            std::wstring t = Top(c);
            XV v;
            if (t == L"WHILE" || (t == L"IF" && c->f->a.size() == 1)) {
                XV cond = Eval(c->f->a.empty() ? nullptr : c->f->a[0], pc);
                double d;
                bool go = ToNum(cond, d) ? d != 0 : true;
                if (!go) {
                    int r = SkipTo(pc, t == L"WHILE", true);
                    if (r < 0) return F_NEXT;
                    pc.row = t == L"WHILE" ? r + 1 : r;
                    if (t != L"WHILE" && Top(CellAt(pc)) == L"ELSE") pc.row++;
                    continue;
                }
                if (t == L"WHILE") loops.push_back({ pc.row, false, L"", 0, 0 });
                pc.row++; continue;
            }
            if (t == L"ELSE" || t == L"ELSE.IF") {             // the IF branch ran: skip the rest
                int r = SkipTo(pc, false, false);
                if (r < 0) return F_NEXT;
                pc.row = r + 1; continue;
            }
            if (t == L"FOR" && c->f->a.size() >= 3) {
                std::wstring var; double a, b, st = 1;
                XV v0 = Eval(c->f->a[0], pc);
                if (!ToStr(v0, var) || !ToNum(Eval(c->f->a[1], pc), a) || !ToNum(Eval(c->f->a[2], pc), b) ||
                    (c->f->a.size() > 3 && !ToNum(Eval(c->f->a[3], pc), st)) || st == 0) return F_NEXT;
                names[Lower(var)] = Num(a);
                loops.push_back({ pc.row, true, Lower(var), b, st });
                pc.row++; continue;
            }
            if (t == L"NEXT") {
                if (loops.empty()) { pc.row++; continue; }
                Loop& l = loops.back();
                if (l.isFor) {
                    double cur; ToNum(names[l.var], cur);
                    cur += l.step;
                    names[l.var] = Num(cur);
                    if (l.step > 0 ? cur <= l.end : cur >= l.end) { pc.row = l.row + 1; continue; }
                    loops.pop_back(); pc.row++; continue;
                }
                pc.row = l.row; loops.pop_back(); continue;     // re-test the WHILE
            }
            v = Exec(c->f, pc);
            results[pc] = v;
            if (v.k == XV::STR && v.pieces >= 2 && v.s.size() >= 4) Note(pc, L"Value: " + Shown(v.s, 90));
            if (flow == F_STOP) return F_STOP;
            if (flow == F_RETURN) return F_RETURN;
            if (flow == F_JUMP) { pc = jump; continue; }
            pc.row++;
        }
        return F_STOP;
    }
};

} // namespace

void XlmEmulate(const Document& doc, Deobf& out) {
    for (size_t bi = 0; bi < doc.BookCount(); bi++) {
        const XlmBook& B = *doc.BookAt(bi);
        if (!B.MacroSheets()) continue;
        Emu em(B, out);
        for (size_t i = 0; i < doc.Nodes().size(); i++) {
            const Node& n = doc.Nodes()[i];
            if (n.kind != NK_XLM || n.xlmBook != (int)bi || n.xlmSheet < 0) continue;
            em.sheetNode[n.xlmSheet] = (int)i;
            const auto& lines = B.sheets[n.xlmSheet].lines;
            for (size_t l = 0; l < lines.size(); l++) if (lines[l].first >= 0) em.lineOf[{ n.xlmSheet, lines[l].second, lines[l].first }] = l;
        }
        // start cells: Auto_Open / Auto_Close names, else the first formula of each macro sheet
        std::vector<Key> starts;
        for (auto& nm : B.names)
            if (nm.f && XlmIsAutoName(nm.name) && (nm.f->k == XNode::REF || nm.f->k == XNode::AREA) && nm.f->sheet >= 0)
                starts.push_back({ nm.f->sheet, nm.f->row, nm.f->col });
        if (starts.empty())
            for (size_t s = 0; s < B.sheets.size(); s++)
                if (B.sheets[s].type == 1)
                    for (auto& c : B.sheets[s].cells) if (c.second.formula) { starts.push_back({ (int)s, c.second.row, c.second.col }); break; }
        for (auto& k : starts) { em.flow = F_NEXT; em.Run(k); }

        // notes per listing line: what the function does, then what the run showed
        for (auto& sn : em.sheetNode) {
            const XlmSheet& sh = B.sheets[sn.first];
            for (size_t l = 0; l < sh.lines.size(); l++) {
                if (sh.lines[l].first < 0) continue;
                Key k{ sn.first, sh.lines[l].second, sh.lines[l].first };
                auto c = sh.cells.find({ k.col, k.row });
                if (c == sh.cells.end()) continue;
                std::wstring txt;
                if (c->second.formula && c->second.f && c->second.f->k == XNode::FUNC) txt = XlmFunctionHelp(c->second.f->s);
                std::vector<std::wstring> parts;
                for (auto& d : em.dyn[k]) parts.push_back(d);
                for (auto& w : em.writer) if (w.second == k && !em.lineOf.count(w.first)) {   // code it wrote that is not in the listing
                    auto run = em.dyn.find(w.first);
                    if (run != em.dyn.end()) for (auto& d : run->second) parts.push_back(em.Name(w.first) + L": " + d);
                }
                for (auto& p : parts) txt += (txt.empty() ? L"" : L"; ") + p;
                if (c->second.formula && !em.executed.count(k) && !starts.empty()) txt += txt.empty() ? L"(not reached when emulated)" : L" (not reached when emulated)";
                if (!c->second.formula) txt = L"Value stored in the sheet";
                if (!txt.empty()) out.notes[sn.second][l].text = txt;
            }
        }
    }
}
