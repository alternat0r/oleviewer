// deobf.cpp - static VBA de-obfuscation (see deobf.h). No VBA is run: a tiny evaluator folds
// string expressions using only pure functions, with a step budget so loops always end.
#include <windows.h>
#include "deobf.h"
#include <cwctype>
#include <cmath>
#include <algorithm>

namespace {

// ------------------------------------------------------------------ helpers
std::wstring Lo(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }
bool HasI(const std::wstring& hay, const wchar_t* needleLower) { return Lo(hay).find(needleLower) != std::wstring::npos; }

std::wstring Shown(const std::wstring& s, size_t max) {        // quoted, control chars visible, shortened
    std::wstring r = L"\"";
    for (size_t i = 0; i < s.size() && r.size() < max; i++) {
        wchar_t c = s[i];
        if (c == L'\r') r += L"\\r"; else if (c == L'\n') r += L"\\n"; else if (c == L'\t') r += L"\\t";
        else if (c < 32) r += L'.'; else r += c;
    }
    if (r.size() >= max) r += L"...";
    r += L"\"";
    if (s.size() > max) r += L" (" + std::to_wstring(s.size()) + L" chars)";
    return r;
}

// ------------------------------------------------------------------ lexer
enum TT { T_NUM, T_STR, T_ID, T_OP };
struct Tok { TT t; std::wstring s; double n = 0; };
typedef std::vector<Tok> Toks;

bool Is(const Toks& t, size_t i, const wchar_t* w) { return i < t.size() && t[i].t == T_ID && !_wcsicmp(t[i].s.c_str(), w); }
bool Op(const Toks& t, size_t i, const wchar_t* o) { return i < t.size() && t[i].t == T_OP && t[i].s == o; }

Toks Lex(const std::wstring& l) {
    Toks t;
    size_t i = 0, n = l.size();
    while (i < n) {
        wchar_t c = l[i];
        if (c == L' ' || c == L'\t') { i++; continue; }
        if (c == L'\'') break;
        if (c == L'"') {
            std::wstring s; i++;
            while (i < n) { if (l[i] == L'"') { if (i + 1 < n && l[i + 1] == L'"') { s += L'"'; i += 2; continue; } i++; break; } s += l[i++]; }
            t.push_back({ T_STR, s }); continue;
        }
        if (c == L'&' && i + 2 < n && (towlower(l[i + 1]) == L'h' || towlower(l[i + 1]) == L'o') && iswxdigit(l[i + 2])) {
            bool hex = towlower(l[i + 1]) == L'h';
            i += 2;
            double v = 0; size_t digits = 0;
            while (i < n && (hex ? iswxdigit(l[i]) != 0 : (l[i] >= L'0' && l[i] <= L'7'))) {
                v = v * (hex ? 16 : 8) + (iswdigit(l[i]) ? l[i] - L'0' : towlower(l[i]) - L'a' + 10); i++; digits++;
            }
            bool lng = i < n && l[i] == L'&';
            if (i < n && (l[i] == L'&' || l[i] == L'%')) i++;
            if (!lng && hex && digits <= 4 && v >= 32768) v -= 65536;      // &HFFFF is an Integer: -1
            t.push_back({ T_NUM, L"", v }); continue;
        }
        if (iswdigit(c) || (c == L'.' && i + 1 < n && iswdigit(l[i + 1]))) {
            size_t s = i;
            while (i < n && (iswdigit(l[i]) || l[i] == L'.')) i++;
            if (i + 1 < n && (l[i] == L'E' || l[i] == L'e') && (iswdigit(l[i + 1]) || l[i + 1] == L'-' || l[i + 1] == L'+')) { i += 2; while (i < n && iswdigit(l[i])) i++; }
            double v = _wtof(l.substr(s, i - s).c_str());
            if (i < n && wcschr(L"!#%@", l[i])) i++;
            else if (i < n && l[i] == L'&' && (i + 1 >= n || !(iswalnum(l[i + 1]) || l[i + 1] == L'"' || l[i + 1] == L'('))) i++;
            t.push_back({ T_NUM, L"", v }); continue;
        }
        if (iswalpha(c) || c == L'_' || c == L'[' || c > 127) {
            size_t s = i;
            if (c == L'[') { while (i < n && l[i] != L']') i++; std::wstring w = l.substr(s + 1, i - s - 1); if (i < n) i++; t.push_back({ T_ID, w }); continue; }
            while (i < n && (iswalnum(l[i]) || l[i] == L'_' || l[i] > 127)) i++;
            if (i < n && l[i] == L'$') i++;
            std::wstring w = l.substr(s, i - s);
            if (t.empty() && !_wcsicmp(w.c_str(), L"Rem")) break;
            t.push_back({ T_ID, w }); continue;
        }
        static const wchar_t* two[] = { L"<>", L"<=", L">=", L":=", nullptr };
        bool done = false;
        for (int k = 0; two[k]; k++) if (l.compare(i, 2, two[k]) == 0) { t.push_back({ T_OP, two[k] }); i += 2; done = true; break; }
        if (!done) { t.push_back({ T_OP, std::wstring(1, c) }); i++; }
    }
    return t;
}

// ------------------------------------------------------------------ program model
enum SK { K_OTHER, K_ASSIGN, K_IF1, K_IF, K_ELSEIF, K_ELSE, K_ENDIF, K_FOR, K_FOREACH, K_NEXT, K_DO, K_LOOP,
          K_WHILE, K_WEND, K_SELECT, K_ENDSELECT, K_EXIT, K_ERRJUNK, K_ONERROR, K_DIM, K_GOTO };

struct Stmt { Toks t; size_t line = 0; SK k = K_OTHER; size_t match = 0, end = 0; size_t eq = 0; std::wstring var; };

struct Proc {
    std::wstring name, lname, kind;      // kind: Sub / Function / Property
    int module = -1; size_t line = 0;
    std::vector<std::wstring> params;
    std::vector<Stmt> body;
};

struct Logical { std::wstring text; size_t line; };

std::vector<Logical> LogicalLines(const std::wstring& src) {
    std::vector<std::wstring> ls;
    std::wstring cur;
    for (size_t i = 0; i < src.size(); i++) {           // same splitting as the viewer: \r\n, \r, \n
        wchar_t c = src[i];
        if (c == L'\r') { if (i + 1 < src.size() && src[i + 1] == L'\n') i++; ls.push_back(cur); cur.clear(); }
        else if (c == L'\n') { ls.push_back(cur); cur.clear(); }
        else cur += c;
    }
    ls.push_back(cur);
    std::vector<Logical> out;
    for (size_t i = 0; i < ls.size(); i++) {
        Logical L{ L"", i };
        for (;; i++) {
            std::wstring l = ls[i];
            while (!l.empty() && (l.back() == L' ' || l.back() == L'\t')) l.pop_back();
            bool cont = l.size() >= 2 && l.back() == L'_' && (l[l.size() - 2] == L' ' || l[l.size() - 2] == L'\t');
            if (cont) l.pop_back();
            L.text += l;
            if (!cont || i + 1 >= ls.size()) break;
            L.text += L' ';
        }
        out.push_back(L);
    }
    return out;
}

// Splits a logical line into statements at top-level ':' (not ":=" and not inside a single-line If).
std::vector<Toks> Statements(const Toks& t) {
    std::vector<Toks> out;
    if (Is(t, 0, L"If")) { out.push_back(t); return out; }
    Toks cur;
    for (size_t i = 0; i < t.size(); i++) {
        if (Op(t, i, L":")) { if (!cur.empty()) out.push_back(cur); cur.clear(); continue; }
        cur.push_back(t[i]);
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

void Classify(Stmt& s) {
    const Toks& t = s.t;
    size_t k = 0;
    if (Is(t, 0, L"Let") || Is(t, 0, L"Set")) k = 1;
    if (k < t.size() && t[k].t == T_ID && Op(t, k + 1, L"=") && !Is(t, 0, L"For") && !Is(t, 0, L"Const")) {
        s.k = K_ASSIGN; s.var = Lo(t[k].s); s.eq = k + 1; return;
    }
    if (Is(t, 0, L"If")) {
        size_t th = 0;
        for (size_t i = 1; i < t.size(); i++) if (Is(t, i, L"Then")) { th = i; break; }
        s.k = th && th + 1 < t.size() ? K_IF1 : K_IF; return;
    }
    if (Is(t, 0, L"ElseIf")) { s.k = K_ELSEIF; return; }
    if (Is(t, 0, L"Else")) { s.k = K_ELSE; return; }
    if (Is(t, 0, L"EndIf") || (Is(t, 0, L"End") && Is(t, 1, L"If"))) { s.k = K_ENDIF; return; }
    if (Is(t, 0, L"For")) { s.k = Is(t, 1, L"Each") ? K_FOREACH : K_FOR; if (s.k == K_FOR && t.size() > 1) s.var = Lo(t[1].s); return; }
    if (Is(t, 0, L"Next")) { s.k = K_NEXT; return; }
    if (Is(t, 0, L"Do")) { s.k = K_DO; return; }
    if (Is(t, 0, L"Loop")) { s.k = K_LOOP; return; }
    if (Is(t, 0, L"While")) { s.k = K_WHILE; return; }
    if (Is(t, 0, L"Wend")) { s.k = K_WEND; return; }
    if (Is(t, 0, L"Select")) { s.k = K_SELECT; return; }
    if (Is(t, 0, L"End") && Is(t, 1, L"Select")) { s.k = K_ENDSELECT; return; }
    if (Is(t, 0, L"Exit")) { s.k = K_EXIT; return; }
    if (Is(t, 0, L"Error") && t.size() > 1) { s.k = K_ERRJUNK; return; }
    if (Is(t, 0, L"On") && Is(t, 1, L"Error")) { s.k = K_ONERROR; return; }
    if (Is(t, 0, L"GoTo") || Is(t, 0, L"GoSub") || (Is(t, 0, L"On") && t.size() > 2)) { s.k = K_GOTO; return; }
    if (Is(t, 0, L"Dim") || Is(t, 0, L"Const") || Is(t, 0, L"Static") || Is(t, 0, L"ReDim") ||
        ((Is(t, 0, L"Private") || Is(t, 0, L"Public")) && (Is(t, 1, L"Const") || t.size() > 1))) { s.k = K_DIM; return; }
}

// Links block statements (If/For/Do/While/Select) to their partners.
void Match(std::vector<Stmt>& b) {
    struct Open { SK k; size_t at; std::vector<size_t> branches, exits; };
    std::vector<Open> st;
    for (size_t i = 0; i < b.size(); i++) {
        Stmt& s = b[i];
        switch (s.k) {
        case K_IF: case K_FOR: case K_FOREACH: case K_DO: case K_WHILE: case K_SELECT: st.push_back({ s.k, i }); break;
        case K_ELSEIF: case K_ELSE:
            if (!st.empty() && st.back().k == K_IF) {
                size_t prev = st.back().branches.empty() ? st.back().at : st.back().branches.back();
                b[prev].match = i;
                st.back().branches.push_back(i);
            }
            break;
        case K_EXIT:
            for (size_t k = st.size(); k-- > 0;) {
                bool f = Is(s.t, 1, L"For") && (st[k].k == K_FOR || st[k].k == K_FOREACH);
                bool d = Is(s.t, 1, L"Do") && st[k].k == K_DO;
                if (f || d) { st[k].exits.push_back(i); break; }
            }
            break;
        case K_ENDIF: case K_NEXT: case K_LOOP: case K_WEND: case K_ENDSELECT: {
            SK want = s.k == K_ENDIF ? K_IF : s.k == K_LOOP ? K_DO : s.k == K_WEND ? K_WHILE : s.k == K_ENDSELECT ? K_SELECT : K_FOR;
            if (st.empty() || !(st.back().k == want || (want == K_FOR && st.back().k == K_FOREACH))) break;
            Open o = st.back(); st.pop_back();
            if (want == K_IF) {
                size_t last = o.branches.empty() ? o.at : o.branches.back();
                b[last].match = i;
                for (size_t br : o.branches) b[br].end = i;
                b[o.at].end = i;
            } else { b[o.at].match = i; s.match = o.at; }
            for (size_t e : o.exits) b[e].match = i;
            break;
        }
        default: break;
        }
    }
}

// ------------------------------------------------------------------ values
struct V {
    enum { UNK, EMPTY, NUM, STR } k = EMPTY;
    double n = 0; std::wstring s; int pieces = 0;
};
V Unk() { V v; v.k = V::UNK; return v; }
V Num(double d) { V v; v.k = V::NUM; v.n = d; return v; }
V Str(const std::wstring& s, int pieces = 0) { V v; v.k = V::STR; v.s = s; v.pieces = pieces; return v; }

std::wstring NumText(double d) {
    wchar_t b[64];
    if (d == std::floor(d) && std::fabs(d) < 1e15) swprintf(b, 64, L"%.0f", d); else swprintf(b, 64, L"%g", d);
    return b;
}
bool ToStr(const V& v, std::wstring& s) {
    switch (v.k) { case V::STR: s = v.s; return true; case V::EMPTY: s.clear(); return true; case V::NUM: s = NumText(v.n); return true; default: return false; }
}
bool ToNum(const V& v, double& d) {
    if (v.k == V::NUM) { d = v.n; return true; }
    if (v.k == V::EMPTY) { d = 0; return true; }
    if (v.k == V::STR) {
        std::wstring t = v.s;
        while (!t.empty() && t.back() == L' ') t.pop_back();
        if (t.empty()) return false;
        wchar_t* e = nullptr; d = wcstod(t.c_str(), &e);
        while (e && *e == L' ') e++;
        return e && !*e;
    }
    return false;
}
double Round(double d) { double f = std::floor(d), r = d - f; return r > 0.5 || (r == 0.5 && std::fmod(f, 2) != 0) ? f + 1 : f; }   // banker's

const wchar_t* kPure[] = { L"chr", L"chrw", L"chrb", L"asc", L"ascw", L"ascb", L"len", L"mid", L"left", L"right", L"replace",
    L"strreverse", L"lcase", L"ucase", L"trim", L"ltrim", L"rtrim", L"space", L"string", L"cstr", L"str", L"cint", L"clng",
    L"clnglng", L"cbyte", L"cdbl", L"csng", L"ccur", L"cbool", L"cvar", L"int", L"fix", L"abs", L"round", L"sgn", L"val", L"hex", L"oct",
    L"instr", L"iif", nullptr };
bool IsPure(const std::wstring& lname) {
    std::wstring n = lname; if (!n.empty() && n.back() == L'$') n.pop_back();
    for (int i = 0; kPure[i]; i++) if (n == kPure[i]) return true;
    return false;
}

// ------------------------------------------------------------------ random-looking names
bool LooksRandom(const std::wstring& w) {
    static const char* kBi =
        "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll "
        "be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na "
        "ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr "
        "od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru ug ds lt pi "
        "rc rr eg au ck ew mu br bi pt ak pu ui rg ib tl ny ki rk ys ob mm fu ph og ms ye ud mb ip ub oi rl gu dr hr cc tw ft wn nu af hu nn eo "
        "vo rv nf xp gn sm fl iz ok nl my gl aw ju oa eq sy sl ps jo lf nv je nk kn gs dy hy ze ks xt bs ik dd cy rp sk xi oe oy ws lv dl rf eu "
        "dg wr xa yi nm eb rb tm xc eh tc gy ja hn yp za gg ym sw bj lm cs ii ix xe oh lk dv lp ax ox uf dm iu sf bt ka yt ek pm ya gt wl rh yl "
        "hs ah yc yn rw hm lw hd lb";
    if (w.size() < 5) return false;
    bool lower = false;
    std::string l;
    for (wchar_t c : w) { if (iswlower(c)) lower = true; if (iswalpha(c) && c < 128) l += (char)towlower(c); }
    if (!lower || l.size() < 5) return false;
    int common = 0, total = 0;
    for (size_t i = 0; i + 1 < l.size(); i++) {
        char b[3] = { l[i], l[i + 1], 0 };
        total++;
        for (const char* p = kBi; *p; p += 3) if (p[0] == b[0] && p[1] == b[1]) { common++; break; }
    }
    double score = (double)common / total;
    int clusters = 0;
    for (size_t i = 1; i + 1 < w.size(); i++) if (iswupper(w[i]) && iswupper(w[i + 1]) && !iswupper(w[i - 1])) clusters++;
    return score < 0.55 || (clusters >= 1 && score < 0.7);
}

// ------------------------------------------------------------------ peeling command layers
bool LooksCmd(const std::wstring& s) {
    std::wstring l = Lo(s);
    return l.find(L"cmd") != std::wstring::npos || l.find(L"/c") != std::wstring::npos || l.find(L"set ") != std::wstring::npos || l.find(L"for ") != std::wstring::npos;
}

bool RemoveCarets(const std::wstring& s, std::wstring& out) {
    size_t n = std::count(s.begin(), s.end(), L'^');
    if (n < 3 || !LooksCmd(s)) return false;
    out.clear();
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == L'^') { if (i + 1 < s.size()) out += s[++i]; continue; }
        out += s[i];
    }
    return true;
}

// cmd /V:ON "set R=<charset>&& for %X in (<indices>) do set O=!O!!R:~%X,1!..."
bool ForIndexDecode(const std::wstring& s, std::wstring& out) {
    std::wstring l = Lo(s);
    for (size_t f = l.find(L"for"); f != std::wstring::npos; f = l.find(L"for", f + 3)) {
        size_t i = f + 3;
        while (i < l.size() && l[i] == L' ') i++;
        if (i >= l.size() || l[i] != L'%') continue;
        while (i < l.size() && l[i] == L'%') i++;
        if (i >= l.size()) continue;
        i++;                                                        // loop variable letter
        while (i < l.size() && l[i] == L' ') i++;
        if (l.compare(i, 2, L"in")) continue;
        i += 2;
        while (i < l.size() && l[i] == L' ') i++;
        if (i >= l.size() || l[i] != L'(') continue;
        size_t close = l.find(L')', i);
        if (close == std::wstring::npos) continue;
        std::vector<int> idx;
        bool ok = true;
        for (size_t k = i + 1; k < close;) {
            if (iswdigit(l[k])) { int v = 0; while (k < close && iswdigit(l[k])) v = v * 10 + (l[k++] - L'0'); idx.push_back(v); }
            else if (l[k] == L' ' || l[k] == L',' || l[k] == L';' || l[k] == L'\t') k++;
            else { ok = false; break; }
        }
        if (!ok || idx.size() < 8) continue;
        size_t bang = l.find(L":~", close);                       // !NAME:~%X,1!
        if (bang == std::wstring::npos) continue;
        size_t ns = l.rfind(L'!', bang);
        if (ns == std::wstring::npos || ns < close) continue;
        std::wstring name = l.substr(ns + 1, bang - ns - 1);
        if (name.empty()) continue;
        size_t set = std::wstring::npos;
        for (size_t p = l.find(L"set"); p != std::wstring::npos && p < f; p = l.find(L"set", p + 3)) {
            size_t q = p + 3;
            while (q < l.size() && (l[q] == L' ' || l[q] == L'"')) q++;
            if (!l.compare(q, name.size(), name) && q + name.size() < l.size() && l[q + name.size()] == L'=') set = q + name.size() + 1;
        }
        if (set == std::wstring::npos) continue;
        size_t e = s.find(L"&&", set);
        if (e == std::wstring::npos || e > f) e = s.find(L'&', set);
        if (e == std::wstring::npos || e > f) continue;
        std::wstring cs = s.substr(set, e - set);
        out.clear();
        for (int v : idx) { if (v < 0 || (size_t)v >= cs.size()) break; out += cs[v]; }
        if (out.size() >= 4) return true;
    }
    return false;
}

bool B64(const std::wstring& s, std::string& out) {
    auto val = [](wchar_t c) -> int {
        if (c >= L'A' && c <= L'Z') return c - L'A';
        if (c >= L'a' && c <= L'z') return c - L'a' + 26;
        if (c >= L'0' && c <= L'9') return c - L'0' + 52;
        if (c == L'+' || c == L'-') return 62;
        if (c == L'/' || c == L'_') return 63;
        return -1;
    };
    out.clear();
    unsigned acc = 0; int bits = 0;
    for (wchar_t c : s) {
        if (c == L'=') break;
        int v = val(c);
        if (v < 0) return false;
        acc = (acc << 6) | v; bits += 6;
        if (bits >= 8) { bits -= 8; out += (char)((acc >> bits) & 0xFF); }
    }
    return !out.empty();
}

// Bytes -> text: UTF-16LE when every other byte is mostly zero, else UTF-8/ANSI. False if not text.
bool BytesToText(const std::string& b, std::wstring& w) {
    if (b.size() < 4) return false;
    size_t zeros = 0;
    for (size_t i = 1; i < b.size(); i += 2) if (!b[i]) zeros++;
    if (zeros * 10 >= (b.size() / 2) * 8) w.assign((const wchar_t*)b.data(), b.size() / 2);
    else {
        int n = MultiByteToWideChar(CP_UTF8, 0, b.data(), (int)b.size(), nullptr, 0);
        w.assign(n, 0);
        if (n) MultiByteToWideChar(CP_UTF8, 0, b.data(), (int)b.size(), &w[0], n);
    }
    size_t good = 0;
    for (wchar_t c : w) if ((c >= 32 && c < 0x7F) || c == L'\r' || c == L'\n' || c == L'\t' || c > 0xA0) good++;
    return !w.empty() && good * 100 >= w.size() * 90;
}

size_t B64Run(const std::wstring& s, size_t p) {
    size_t e = p;
    while (e < s.size() && (iswalnum(s[e]) || s[e] == L'+' || s[e] == L'/')) e++;
    while (e < s.size() && s[e] == L'=') e++;
    return e;
}

// powershell ... -e / -enc / -EncodedCommand <base64>
bool PsEncoded(const std::wstring& s, std::wstring& out) {
    std::wstring l = Lo(s);
    if (l.find(L"powershell") == std::wstring::npos && l.find(L"pwsh") == std::wstring::npos) return false;
    for (size_t p = l.find(L'-'); p != std::wstring::npos; p = l.find(L'-', p + 1)) {
        if (p && l[p - 1] != L' ' && l[p - 1] != L'"' && l[p - 1] != L'\'') continue;
        size_t q = p + 1;
        while (q < l.size() && iswalpha(l[q])) q++;
        std::wstring flag = l.substr(p + 1, q - p - 1);
        if (flag.empty() || !(std::wstring(L"encodedcommand").compare(0, flag.size(), flag) == 0 || flag == L"ec")) continue;
        while (q < l.size() && (l[q] == L' ' || l[q] == L'"' || l[q] == L'\'')) q++;
        size_t e = B64Run(s, q);
        if (e - q < 16) continue;
        std::string b;
        if (B64(s.substr(q, e - q), b) && BytesToText(b, out)) return true;
    }
    return false;
}

// FromBase64String('...') or a long standalone Base64 run that decodes to text.
bool Base64Text(const std::wstring& s, std::wstring& out) {
    for (size_t p = 0; p < s.size(); p++) {
        if (!(iswalnum(s[p]) || s[p] == L'+' || s[p] == L'/') || (p && (iswalnum(s[p - 1]) || s[p - 1] == L'+' || s[p - 1] == L'/'))) continue;
        size_t e = B64Run(s, p);
        if (e - p < 40) { p = e; continue; }
        std::wstring run = s.substr(p, e - p);
        bool mixed = false;
        for (wchar_t c : run) if (iswdigit(c) || c == L'+' || c == L'/') { mixed = true; break; }
        std::string b;
        if (mixed && B64(run, b) && BytesToText(b, out)) {
            out = s.substr(0, p) + L"\n" + out + L"\n" + s.substr(e);
            return true;
        }
        p = e;
    }
    return false;
}

// PowerShell scripts on one line: break after ';' (outside quotes) so they read like code.
std::wstring PrettyPs(const std::wstring& s) {
    if (s.size() < 100 || s.find(L'\n') != std::wstring::npos) return s;
    std::wstring r;
    wchar_t q = 0;
    for (size_t i = 0; i < s.size(); i++) {
        wchar_t c = s[i];
        r += c;
        if (q) { if (c == q) q = 0; continue; }
        if (c == L'\'' || c == L'"') { q = c; continue; }
        if (c == L';' || c == L'{') { r += L'\n'; while (i + 1 < s.size() && s[i + 1] == L' ') i++; }
    }
    return r;
}

void Peel(DecodedChain& ch) {
    std::wstring cur = ch.layers.back().text, next;
    for (int round = 0; round < 8; round++) {
        if (RemoveCarets(cur, next)) ch.layers.push_back({ L"cmd.exe: ^ escape characters removed", next });
        else if (ForIndexDecode(cur, next)) ch.layers.push_back({ L"cmd.exe /V:ON: FOR loop picks characters by position - rebuilt text", next });
        else if (PsEncoded(cur, next)) { next = PrettyPs(next); ch.layers.push_back({ L"PowerShell -EncodedCommand: Base64 (UTF-16) decoded", next }); }
        else if (Base64Text(cur, next)) ch.layers.push_back({ L"Base64 text decoded", next });
        else break;
        cur = next;
    }
}

// ------------------------------------------------------------------ evaluator
class Interp {
public:
    std::vector<Proc>& P;
    Deobf& out;
    std::map<std::wstring, int> byName;
    std::map<std::wstring, V> consts;
    std::set<std::wstring> globals;
    std::map<std::wstring, V> memo;
    std::set<std::wstring> busy;
    long budget = 0;
    int depth = 0;
    // recording (top-level pass of one procedure)
    bool rec = false, lin = false;
    int curModule = -1;
    std::wstring curProc;
    typedef std::map<std::wstring, V> Env;
    struct Last { std::wstring note, str; int times = 0; };
    std::map<size_t, Last> lastAssign;          // recording pass: latest value per line (loops run lines many times)

    Interp(std::vector<Proc>& p, Deobf& o) : P(p), out(o) {}

    // ---- expressions
    V Expr(const Toks& t, size_t& i, Env& e) { return Or(t, i, e); }

    V Or(const Toks& t, size_t& i, Env& e) {
        V a = And(t, i, e);
        while (Is(t, i, L"Or") || Is(t, i, L"Xor")) {
            bool x = Is(t, i, L"Xor"); i++;
            V b = And(t, i, e); double p, q;
            a = ToNum(a, p) && ToNum(b, q) ? Num(x ? (double)((long long)p ^ (long long)q) : (double)((long long)p | (long long)q)) : Unk();
        }
        return a;
    }
    V And(const Toks& t, size_t& i, Env& e) {
        V a = Not(t, i, e);
        while (Is(t, i, L"And")) { i++; V b = Not(t, i, e); double p, q; a = ToNum(a, p) && ToNum(b, q) ? Num((double)((long long)p & (long long)q)) : Unk(); }
        return a;
    }
    V Not(const Toks& t, size_t& i, Env& e) {
        if (Is(t, i, L"Not")) { i++; V a = Not(t, i, e); double p; return ToNum(a, p) ? Num((double)~(long long)p) : Unk(); }
        return Cmp(t, i, e);
    }
    V Cmp(const Toks& t, size_t& i, Env& e) {
        V a = Cat(t, i, e);
        while (i < t.size() && t[i].t == T_OP && (t[i].s == L"=" || t[i].s == L"<>" || t[i].s == L"<" || t[i].s == L">" || t[i].s == L"<=" || t[i].s == L">=")) {
            std::wstring o = t[i++].s;
            V b = Cat(t, i, e);
            if (a.k == V::UNK || b.k == V::UNK) { a = Unk(); continue; }
            int c;
            double p, q;
            bool num = (a.k == V::NUM || b.k == V::NUM || (a.k == V::EMPTY && b.k == V::EMPTY)) && ToNum(a, p) && ToNum(b, q);
            if (num) c = p < q ? -1 : p > q;
            else { std::wstring x, y; ToStr(a, x); ToStr(b, y); c = x.compare(y); c = c < 0 ? -1 : c > 0; }
            bool r = o == L"=" ? c == 0 : o == L"<>" ? c != 0 : o == L"<" ? c < 0 : o == L">" ? c > 0 : o == L"<=" ? c <= 0 : c >= 0;
            a = Num(r ? -1 : 0);
        }
        return a;
    }
    V Cat(const Toks& t, size_t& i, Env& e) {
        V a = Add(t, i, e);
        while (Op(t, i, L"&")) {
            i++;
            V b = Add(t, i, e);
            std::wstring x, y;
            a = ToStr(a, x) && ToStr(b, y) ? Str(x + y, a.pieces + b.pieces) : Unk();
        }
        return a;
    }
    V Add(const Toks& t, size_t& i, Env& e) {
        V a = Mod(t, i, e);
        while (Op(t, i, L"+") || Op(t, i, L"-")) {
            bool plus = t[i++].s == L"+";
            V b = Mod(t, i, e);
            if (a.k == V::UNK || b.k == V::UNK) { a = Unk(); continue; }
            double p, q;
            if (plus && (a.k == V::STR || b.k == V::STR) && !(a.k == V::NUM || b.k == V::NUM)) {
                std::wstring x, y; ToStr(a, x); ToStr(b, y); a = Str(x + y, a.pieces + b.pieces);
            } else if (plus && a.k == V::EMPTY && b.k == V::EMPTY) a = V();
            else if (ToNum(a, p) && ToNum(b, q)) a = Num(plus ? p + q : p - q);
            else if (plus) { std::wstring x, y; ToStr(a, x); ToStr(b, y); a = Str(x + y, a.pieces + b.pieces); }
            else a = Unk();
        }
        return a;
    }
    V Mod(const Toks& t, size_t& i, Env& e) {
        V a = IDiv(t, i, e);
        while (Is(t, i, L"Mod")) { i++; V b = IDiv(t, i, e); double p, q; a = ToNum(a, p) && ToNum(b, q) && Round(q) != 0 ? Num(std::fmod(Round(p), Round(q))) : Unk(); }
        return a;
    }
    V IDiv(const Toks& t, size_t& i, Env& e) {
        V a = Mul(t, i, e);
        while (Op(t, i, L"\\")) { i++; V b = Mul(t, i, e); double p, q; a = ToNum(a, p) && ToNum(b, q) && Round(q) != 0 ? Num(std::trunc(Round(p) / Round(q))) : Unk(); }
        return a;
    }
    V Mul(const Toks& t, size_t& i, Env& e) {
        V a = Unary(t, i, e);
        while (Op(t, i, L"*") || Op(t, i, L"/")) {
            bool mul = t[i++].s == L"*";
            V b = Unary(t, i, e); double p, q;
            a = ToNum(a, p) && ToNum(b, q) && (mul || q != 0) ? Num(mul ? p * q : p / q) : Unk();
        }
        return a;
    }
    V Unary(const Toks& t, size_t& i, Env& e) {
        if (Op(t, i, L"-")) { i++; V a = Unary(t, i, e); double p; return ToNum(a, p) ? Num(-p) : Unk(); }
        if (Op(t, i, L"+")) { i++; return Unary(t, i, e); }
        return Pow(t, i, e);
    }
    V Pow(const Toks& t, size_t& i, Env& e) {
        V a = Prim(t, i, e);
        while (Op(t, i, L"^")) { i++; V b = Prim(t, i, e); double p, q; a = ToNum(a, p) && ToNum(b, q) ? Num(std::pow(p, q)) : Unk(); }
        return a;
    }

    void SkipMembers(const Toks& t, size_t& i) {
        while (Op(t, i, L".") || Op(t, i, L"!")) {
            i++;
            if (i < t.size() && t[i].t == T_ID) i++;
            if (Op(t, i, L"(")) SkipParens(t, i);
        }
    }
    static void SkipParens(const Toks& t, size_t& i) {
        int d = 0;
        for (; i < t.size(); i++) { if (Op(t, i, L"(")) d++; else if (Op(t, i, L")") && --d == 0) { i++; return; } }
    }
    std::vector<V> Args(const Toks& t, size_t& i, Env& e, bool parens) {
        std::vector<V> a;
        if (parens) i++;
        while (i < t.size()) {
            if (parens && Op(t, i, L")")) { i++; break; }
            if (!parens && Op(t, i, L")")) break;
            if (Op(t, i, L",")) { a.push_back(V()); i++; continue; }
            if (i + 1 < t.size() && t[i].t == T_ID && Op(t, i + 1, L":=")) i += 2;
            size_t before = i;
            a.push_back(Expr(t, i, e));
            if (i == before) i++;                               // unknown token: make progress
            if (Op(t, i, L",")) i++;
        }
        return a;
    }

    V Prim(const Toks& t, size_t& i, Env& e) {
        if (i >= t.size()) return Unk();
        const Tok& k = t[i];
        if (k.t == T_NUM) { i++; return Num(k.n); }
        if (k.t == T_STR) { i++; return Str(k.s, 1); }
        if (Op(t, i, L"(")) {
            i++;
            V v = Expr(t, i, e);
            if (Op(t, i, L")")) i++;
            if (Op(t, i, L".")) { SkipMembers(t, i); return Unk(); }
            return v;
        }
        if (Op(t, i, L".") || Op(t, i, L"!")) { SkipMembers(t, i); return Unk(); }
        if (k.t != T_ID) { i++; return Unk(); }
        std::wstring ln = Lo(k.s);
        i++;
        if (ln == L"new") { if (i < t.size() && t[i].t == T_ID) i++; SkipMembers(t, i); return Unk(); }
        if (ln == L"true") return Num(-1);
        if (ln == L"false") return Num(0);
        if (ln == L"empty") return V();
        if (ln == L"vbcrlf" || ln == L"vbnewline") return Str(L"\r\n");
        if (ln == L"vbcr") return Str(L"\r");
        if (ln == L"vblf") return Str(L"\n");
        if (ln == L"vbtab") return Str(L"\t");
        if (ln == L"vbnullstring") return Str(L"");
        if (ln == L"vbnullchar") return Str(std::wstring(1, L'\0'));
        if (ln == L"nothing" || ln == L"null") return Unk();
        bool call = Op(t, i, L"(");
        std::vector<V> args;
        if (call) args = Args(t, i, e, true);
        V r;
        auto ev = e.find(ln);
        if (!call && ev != e.end()) r = ev->second;
        else if (call && IsPure(ln)) r = Builtin(ln, args);
        else if (byName.count(ln)) r = CallProc(byName[ln], args);
        else if (call) r = Unk();                               // arrays, unknown functions, objects
        else if (consts.count(ln)) r = consts[ln];
        else if (globals.count(ln)) r = Unk();
        else r = V();                                           // never assigned: Empty
        if (Op(t, i, L".") || Op(t, i, L"!")) { SkipMembers(t, i); return Unk(); }
        return r;
    }

    V Builtin(std::wstring f, const std::vector<V>& a) {
        if (!f.empty() && f.back() == L'$') f.pop_back();
        for (auto& v : a) if (v.k == V::UNK) return Unk();
        auto S = [&](size_t k, std::wstring& s) { return k < a.size() && ToStr(a[k], s); };
        auto N = [&](size_t k, double& d) { return k < a.size() && ToNum(a[k], d); };
        std::wstring s, s2, s3; double d, d2, d3;
        int pieces = 0;
        for (auto& v : a) pieces += v.pieces;
        if (f == L"chr" || f == L"chrw" || f == L"chrb") {
            if (!N(0, d)) return Unk();
            long c = (long)Round(d);
            if (c < 0) c += 65536;
            if (c < 0 || c > 0xFFFF) return Unk();
            return Str(std::wstring(1, (wchar_t)c), pieces + 1);
        }
        if (f == L"asc" || f == L"ascw" || f == L"ascb") return S(0, s) && !s.empty() ? Num(s[0]) : Unk();
        if (f == L"len") return S(0, s) ? Num((double)s.size()) : Unk();
        if (f == L"mid") {
            if (!S(0, s) || !N(1, d)) return Unk();
            long st = (long)Round(d) - 1;
            if (st < 0) return Unk();
            if ((size_t)st >= s.size()) return Str(L"", pieces);
            size_t n = std::wstring::npos;
            if (a.size() > 2 && a[2].k != V::EMPTY) { if (!N(2, d2) || d2 < 0) return Unk(); n = (size_t)Round(d2); }
            return Str(s.substr(st, n), pieces);
        }
        if (f == L"left" || f == L"right") {
            if (!S(0, s) || !N(1, d) || d < 0) return Unk();
            size_t n = (size_t)Round(d); if (n > s.size()) n = s.size();
            return Str(f == L"left" ? s.substr(0, n) : s.substr(s.size() - n), pieces);
        }
        if (f == L"replace") {
            if (!S(0, s) || !S(1, s2) || !S(2, s3)) return Unk();
            if (s2.empty()) return Str(s, pieces);
            std::wstring r;
            for (size_t p = 0;;) { size_t q = s.find(s2, p); if (q == std::wstring::npos) { r += s.substr(p); break; } r += s.substr(p, q - p) + s3; p = q + s2.size(); }
            return Str(r, pieces);
        }
        if (f == L"strreverse") { if (!S(0, s)) return Unk(); std::reverse(s.begin(), s.end()); return Str(s, pieces); }
        if (f == L"lcase" || f == L"ucase") { if (!S(0, s)) return Unk(); for (auto& c : s) c = f == L"lcase" ? (wchar_t)towlower(c) : (wchar_t)towupper(c); return Str(s, pieces); }
        if (f == L"trim" || f == L"ltrim" || f == L"rtrim") {
            if (!S(0, s)) return Unk();
            if (f != L"rtrim") s.erase(0, s.find_first_not_of(L' ') == std::wstring::npos ? s.size() : s.find_first_not_of(L' '));
            if (f != L"ltrim") while (!s.empty() && s.back() == L' ') s.pop_back();
            return Str(s, pieces);
        }
        if (f == L"space") return N(0, d) && d >= 0 && d < 100000 ? Str(std::wstring((size_t)d, L' '), pieces) : Unk();
        if (f == L"string") {
            if (!N(0, d) || d < 0 || d > 100000 || a.size() < 2) return Unk();
            wchar_t c;
            if (a[1].k == V::STR) { if (a[1].s.empty()) return Unk(); c = a[1].s[0]; } else if (N(1, d2)) c = (wchar_t)(long)d2; else return Unk();
            return Str(std::wstring((size_t)d, c), pieces);
        }
        if (f == L"cstr") return S(0, s) ? Str(s, pieces) : Unk();
        if (f == L"str") { if (!N(0, d)) return Unk(); return Str((d >= 0 ? L" " : L"") + NumText(d), pieces); }
        if (f == L"hex" || f == L"oct") {
            if (!N(0, d)) return Unk();
            wchar_t b[32]; swprintf(b, 32, f == L"hex" ? L"%llX" : L"%llo", (unsigned long long)(long long)Round(d));
            return Str(b, pieces);
        }
        if (f == L"val") { if (!S(0, s)) return Unk(); return Num(_wtof(s.c_str())); }
        if (f == L"instr") {
            size_t k = 0; double st = 1;
            if (a.size() >= 3 && a[0].k == V::NUM) { st = a[0].n; k = 1; }
            if (!S(k, s) || !S(k + 1, s2) || st < 1) return Unk();
            size_t p = s.find(s2, (size_t)st - 1);
            return Num(p == std::wstring::npos ? 0 : (double)p + 1);
        }
        if (f == L"iif") { if (!N(0, d) || a.size() < 3) return Unk(); return d != 0 ? a[1] : a[2]; }
        if (!N(0, d)) return Unk();
        if (f == L"cint" || f == L"clng" || f == L"clnglng" || f == L"cbyte" || f == L"round") return Num(Round(d));
        if (f == L"int") return Num(std::floor(d));
        if (f == L"fix") return Num(std::trunc(d));
        if (f == L"abs") return Num(std::fabs(d));
        if (f == L"sgn") return Num(d > 0 ? 1 : d < 0 ? -1 : 0);
        if (f == L"cbool") return Num(d != 0 ? -1 : 0);
        (void)d3;
        return Num(d);                                          // cdbl / csng / ccur / cvar
    }

    V CallProc(int pi, const std::vector<V>& args) {
        Proc& p = P[pi];
        if (depth >= 12 || busy.count(p.lname) || budget <= 0) return Unk();
        bool cacheable = p.params.empty() && args.empty();
        if (cacheable) { auto m = memo.find(p.lname); if (m != memo.end()) return m->second; }
        bool r0 = rec, l0 = lin;
        rec = false; lin = false;
        V v = Run(pi, args);
        rec = r0; lin = l0;
        if (cacheable && budget > 0) memo[p.lname] = v;
        return v;
    }

    // ---- statements
    void Note(size_t line, const std::wstring& text, bool junk = false) {
        if (curModule < 0) return;
        LineNote& n = out.notes[curModule][line];
        if (junk) { if (n.text.empty()) { n.text = text; n.junk = true; } return; }
        if (n.junk) return;                                     // junk stays junk
        if (n.text.find(text) != std::wstring::npos) return;
        n.text = n.text.empty() ? text : n.text + L"; " + text;
    }

    static bool SingleLiteral(const Stmt& s) { return s.t.size() == s.eq + 2 && s.t[s.eq + 1].t == T_STR; }

    void NoteAssign(const Proc& p, const Stmt& s, const V& v) {
        Last& la = lastAssign[s.line];
        la.times++;
        if (v.k != V::STR || SingleLiteral(s)) { la.note.clear(); la.str.clear(); return; }
        std::wstring shown = Shown(v.s, 90);
        std::wstring txt = s.var == p.lname ? L"Returns " + shown : L"Sets " + s.t[s.eq - 1].s + L" to " + shown;
        if (v.pieces >= 3) txt += L" - joined from " + std::to_wstring(v.pieces) + L" pieces";
        if (lin) txt += L" (if this line runs)";
        la.note = txt;
        la.str.clear();
        std::wstring l = Lo(v.s);
        static const wchar_t* sus[] = { L"http", L"://", L".exe", L".dll", L"powershell", L"cmd", L"wscript", L"mshta", L"regsvr32",
                                        L"rundll32", L"certutil", L"\\\\", L"bitsadmin", L"schtasks", L".vbs", L".js", L".ps1", L".bat", nullptr };
        for (int k = 0; sus[k]; k++)
            if (l.find(sus[k]) != std::wstring::npos && v.s.size() >= 6) { la.str = v.s; break; }
    }

    // End of a recording pass: one note per line with its final value.
    void FlushAssign() {
        for (auto& e : lastAssign) {
            const Last& la = e.second;
            if (!la.note.empty()) {
                std::wstring txt = la.times > 1 ? la.note + L" (value after the last of " + std::to_wstring(la.times) + L" runs)" : la.note;
                LineNote& n = out.notes[curModule][e.first];
                if (!n.junk && n.text.find(txt) == std::wstring::npos) n.text = n.text.empty() ? txt : txt + L"; " + n.text;
            }
            if (!la.str.empty()) out.strings.push_back({ curModule, (int)e.first + 1, la.str });
        }
        lastAssign.clear();
    }

    void Sinks(const Stmt& s, Env& e) {
        const Toks& t = s.t;
        std::wstring all;
        for (auto& k : t) if (k.t == T_STR) all += Lo(k.s) + L" ";
        for (size_t k = 0; k < t.size(); k++) {
            if (t[k].t != T_ID) continue;
            std::wstring w = Lo(t[k].s);
            bool dot = k > 0 && Op(t, k - 1, L".");
            bool isSink = dot ? (w == L"run" || w == L"exec" || w == L"shellexecute" || w == L"create" || w == L"execute" || w == L"executestatement" || w == L"eval")
                              : (w == L"shell" || w == L"executeglobal" || w == L"eval" || w == L"urldownloadtofile" || w == L"urldownloadtofilea" || w == L"urldownloadtofilew");
            bool isOpen = dot && w == L"open";
            if (!isSink && !isOpen) continue;
            if (!dot && k > 0 && (Is(t, k - 1, L"Function") || Is(t, k - 1, L"Sub") || Is(t, k - 1, L"Declare") || Is(t, k - 1, L"Lib"))) continue;
            size_t i = k + 1;
            bool parens = Op(t, i, L"(");
            std::vector<V> args = Args(t, i, e, parens);
            size_t ai = 0;
            if (isOpen) { if (args.size() < 2 || args[0].k != V::STR || !(Lo(args[0].s) == L"get" || Lo(args[0].s) == L"post")) continue; ai = 1; }
            if (w.compare(0, 17, L"urldownloadtofile") == 0) ai = 1;
            if (w == L"shellexecute" && args.size() > 1 && args[0].k == V::STR) {    // ShellExecute(file, args, ...)
                std::wstring x, y; ToStr(args[0], x); if (args[1].k == V::STR || args[1].k == V::EMPTY) { ToStr(args[1], y); args[0] = Str(x + L" " + y, args[0].pieces + args[1].pieces); }
            }
            if (ai >= args.size()) continue;
            const V& v = args[ai];
            std::wstring sink = dot ? L"." + t[k].s : t[k].s;
            if (all.find(L"wscript.shell") != std::wstring::npos) sink = L"WScript.Shell" + sink;
            else if (all.find(L"shell.application") != std::wstring::npos) sink = L"Shell.Application" + sink;
            else if (all.find(L"win32_process") != std::wstring::npos) sink = L"Win32_Process" + sink;
            if (isOpen) sink = L"HTTP request (.Open)";
            if (v.k == V::STR && v.s.size() >= 4) {
                if (isOpen || ai == 1) {
                    out.strings.push_back({ curModule, (int)s.line + 1, v.s });
                    Note(s.line, (isOpen ? L"Requests " : L"Downloads ") + Shown(v.s, 90));
                    continue;
                }
                bool dup = false;
                for (auto& c : out.chains) if (c.module == curModule && c.line == (int)s.line + 1 && c.layers[0].text == v.s) dup = true;
                if (dup) continue;
                DecodedChain ch;
                ch.module = curModule; ch.line = (int)s.line + 1; ch.proc = curProc; ch.sink = sink; ch.pieces = v.pieces;
                ch.layers.push_back({ L"VBA expression evaluated (strings joined, Chr() and functions resolved)", v.s });
                Peel(ch);
                out.chains.push_back(ch);
                std::wstring txt = L"Runs " + Shown(v.s, 60);
                if (ch.layers.size() > 1) {
                    std::wstring last = ch.layers.back().text;
                    for (auto& c : last) if (c == L'\r' || c == L'\n') c = L' ';
                    txt += L" - hidden command, " + std::to_wstring(ch.layers.size() - 1) + L" layer(s) decoded, ends as " + Shown(last, 70) +
                           L" (see 'Decoded commands')";
                }
                Note(s.line, txt);
            } else if (v.k == V::UNK) Note(s.line, L"Runs a command that is built at run time (could not be decoded without running it)");
        }
    }

    // Executes a single statement from a single-line If. False = stop the procedure.
    bool Simple(const Proc& p, const Toks& t, size_t line, Env& e) {
        Stmt s; s.t = t; s.line = line; Classify(s);
        if (s.k == K_EXIT) return false;
        if (s.k == K_ASSIGN) { size_t i = s.eq + 1; V v = Expr(s.t, i, e); if (rec) NoteAssign(p, s, v); if (rec) Sinks(s, e); e[s.var] = v; }
        else if (rec) Sinks(s, e);
        return true;
    }

    bool Cond(const Toks& t, size_t from, size_t to, Env& e, int& r) {
        Toks sub(t.begin() + from, t.begin() + (to < t.size() ? to : t.size()));
        size_t i = 0;
        V v = Expr(sub, i, e);
        double d;
        if (!ToNum(v, d)) return false;
        r = d != 0;
        return true;
    }
    static size_t Find(const Toks& t, size_t from, const wchar_t* w) {
        int d = 0;
        for (size_t i = from; i < t.size(); i++) {
            if (Op(t, i, L"(")) d++; else if (Op(t, i, L")")) d--;
            else if (!d && Is(t, i, w)) return i;
        }
        return t.size();
    }

    V Run(int pi, const std::vector<V>& args) {
        Proc& p = P[pi];
        Env e;
        for (size_t k = 0; k < p.params.size(); k++) e[p.params[k]] = k < args.size() ? args[k] : V();
        busy.insert(p.lname); depth++;
        bool ok = Exec(p, e);
        depth--; busy.erase(p.lname);
        if (!ok) return Unk();
        auto f = e.find(p.lname);
        return f == e.end() ? V() : f->second;
    }

    // Runs the body. Returns false when the result is unknown (unsupported flow, unknown condition, budget).
    bool Exec(const Proc& p, Env& e) {
        const std::vector<Stmt>& B = p.body;
        std::map<size_t, std::pair<double, double>> loops;     // For pc -> (end, step)
        bool known = true;
        size_t pc = 0;
        auto Abort = [&]() -> bool { if (!rec) return true; known = false; lin = true; return false; };   // true = stop now
        while (pc < B.size()) {
            if (--budget < 0) return false;
            const Stmt& s = B[pc];
            int c = 0;
            switch (s.k) {
            case K_ASSIGN: {
                size_t i = s.eq + 1;
                if (rec) Sinks(s, e);
                V v = Expr(s.t, i, e);
                if (rec) NoteAssign(p, s, v);
                e[s.var] = v;
                pc++; break;
            }
            case K_IF1: {
                size_t th = Find(s.t, 1, L"Then"), el = Find(s.t, th + 1, L"Else");
                if (!lin && Cond(s.t, 1, th, e, c)) {
                    Toks part(s.t.begin() + (c ? th + 1 : (el < s.t.size() ? el + 1 : s.t.size())), s.t.begin() + (c ? el : s.t.size()));
                    for (auto& st : Statements(part)) if (!Simple(p, st, s.line, e)) return known;
                } else {
                    if (!lin && Abort()) return false;
                    Toks part(s.t.begin() + th + 1, s.t.begin() + el);
                    for (auto& st : Statements(part)) Simple(p, st, s.line, e);
                }
                pc++; break;
            }
            case K_IF: {
                if (lin) { pc++; break; }
                if (!Cond(s.t, 1, Find(s.t, 1, L"Then"), e, c)) { if (Abort()) return false; pc++; break; }
                if (c) { pc++; break; }
                pc = s.match;
                while (pc && pc < B.size()) {
                    const Stmt& b = B[pc];
                    if (b.k == K_ELSEIF) {
                        if (!Cond(b.t, 1, Find(b.t, 1, L"Then"), e, c)) { if (Abort()) return false; pc++; break; }
                        if (c) { pc++; break; }
                        pc = b.match;
                    } else { pc++; break; }                     // Else or End If
                }
                if (!pc) return known;
                break;
            }
            case K_ELSEIF: case K_ELSE: pc = lin || !s.end ? pc + 1 : s.end + 1; break;
            case K_FOR: {
                if (lin) { pc++; break; }
                if (!loops.count(pc)) {
                    if (s.t.size() < 4) { if (Abort()) return false; pc++; break; }
                    size_t to = Find(s.t, 3, L"To"), step = Find(s.t, to + 1, L"Step");
                    int dummy;
                    (void)dummy;
                    Toks a(s.t.begin() + 3, s.t.begin() + to), b(s.t.begin() + (to < s.t.size() ? to + 1 : to), s.t.begin() + step);
                    size_t i = 0, j = 0;
                    V v0 = Expr(a, i, e), v1 = Expr(b, j, e), v2 = Num(1);
                    if (step < s.t.size()) { Toks c2(s.t.begin() + step + 1, s.t.end()); size_t k = 0; v2 = Expr(c2, k, e); }
                    double x, y, z;
                    if (!ToNum(v0, x) || !ToNum(v1, y) || !ToNum(v2, z) || z == 0 || !s.match) { if (Abort()) return false; pc++; break; }
                    e[s.var] = Num(x);
                    loops[pc] = { y, z };
                }
                double v;
                auto lp = loops[pc];
                if (!ToNum(e[s.var], v)) return false;
                if (lp.second > 0 ? v <= lp.first : v >= lp.first) pc++;
                else { loops.erase(pc); pc = s.match + 1; }
                break;
            }
            case K_NEXT: {
                if (lin || !s.match || !loops.count(s.match)) { pc++; break; }
                const Stmt& f = B[s.match];
                double v;
                if (!ToNum(e[f.var], v)) return false;
                e[f.var] = Num(v + loops[s.match].second);
                pc = s.match;
                break;
            }
            case K_DO: case K_WHILE: {
                if (lin) { pc++; break; }
                bool top = s.k == K_WHILE || Is(s.t, 1, L"While") || Is(s.t, 1, L"Until");
                if (top) {
                    bool until = Is(s.t, 1, L"Until");
                    if (!Cond(s.t, s.k == K_WHILE ? 1 : 2, s.t.size(), e, c)) { if (Abort()) return false; pc++; break; }
                    if (until) c = !c;
                    if (!c) { pc = s.match ? s.match + 1 : B.size(); break; }
                }
                pc++; break;
            }
            case K_LOOP: case K_WEND: {
                if (lin || !s.match) { pc++; break; }
                if (Is(s.t, 1, L"While") || Is(s.t, 1, L"Until")) {
                    if (!Cond(s.t, 2, s.t.size(), e, c)) { if (Abort()) return false; pc++; break; }
                    if (Is(s.t, 1, L"Until")) c = !c;
                    pc = c ? s.match + 1 : pc + 1;
                } else pc = s.match;
                break;
            }
            case K_EXIT:
                if (lin) { pc++; break; }
                if (Is(s.t, 1, L"Function") || Is(s.t, 1, L"Sub") || Is(s.t, 1, L"Property") || !s.match) return known;
                pc = s.match + 1; break;
            case K_FOREACH: case K_SELECT: case K_GOTO:
                if (!lin && Abort()) return false;
                pc++; break;
            case K_DIM:
                if (Is(s.t, 0, L"Const") || Is(s.t, 1, L"Const")) {
                    for (size_t k = 0; k + 1 < s.t.size(); k++)
                        if (s.t[k].t == T_ID && Op(s.t, k + 1, L"=")) {
                            size_t i = k + 2; Toks rest(s.t.begin(), s.t.end());
                            e[Lo(s.t[k].s)] = Expr(rest, i, e);
                            k = i;
                        }
                }
                pc++; break;
            default:
                if (rec) Sinks(s, e);
                pc++; break;
            }
        }
        return known;
    }
};

// ------------------------------------------------------------------ parsing a project
struct Project {
    std::vector<Proc> procs;
    std::map<int, std::vector<Stmt>> moduleLevel;            // module id -> statements outside procedures
};

void Parse(const Document& doc, const std::vector<int>& modules, Project& pj) {
    for (int m : modules) {
        Proc* cur = nullptr;
        for (const Logical& L : LogicalLines(doc.Get(m).text)) {
            Toks t = Lex(L.text);
            if (t.empty()) continue;
            if (Is(t, 0, L"Attribute")) continue;
            size_t k = 0;
            while (Is(t, k, L"Public") || Is(t, k, L"Private") || Is(t, k, L"Friend") || Is(t, k, L"Static")) k++;
            if (!cur && (Is(t, k, L"Sub") || Is(t, k, L"Function") || Is(t, k, L"Property")) && k + 1 < t.size()) {
                Proc p;
                p.kind = t[k].s;
                size_t at = k + 1;
                if (Is(t, k, L"Property") && at + 1 < t.size()) at++;
                p.name = t[at].s; p.lname = Lo(p.name); p.module = m; p.line = L.line;
                if (Op(t, at + 1, L"(")) {
                    bool expect = true;
                    int d = 0;
                    for (size_t i = at + 1; i < t.size(); i++) {
                        if (Op(t, i, L"(")) { d++; continue; }
                        if (Op(t, i, L")")) { if (--d == 0) break; continue; }
                        if (d != 1) continue;
                        if (Op(t, i, L",")) { expect = true; continue; }
                        if (expect && t[i].t == T_ID && !Is(t, i, L"ByVal") && !Is(t, i, L"ByRef") && !Is(t, i, L"Optional") && !Is(t, i, L"ParamArray")) {
                            p.params.push_back(Lo(t[i].s)); expect = false;
                        }
                    }
                }
                pj.procs.push_back(p);
                cur = &pj.procs.back();
                continue;
            }
            if (cur && Is(t, 0, L"End") && (Is(t, 1, L"Sub") || Is(t, 1, L"Function") || Is(t, 1, L"Property"))) { Match(cur->body); cur = nullptr; continue; }
            for (auto& st : Statements(t)) {
                Stmt s; s.t = st; s.line = L.line; Classify(s);
                (cur ? cur->body : pj.moduleLevel[m]).push_back(s);
            }
        }
        if (cur) Match(cur->body);
    }
}

bool PureRhs(const Stmt& s, const std::map<std::wstring, int>& byName) {
    for (size_t i = s.eq + 1; i < s.t.size(); i++) {
        if (Op(s.t, i, L".") || Op(s.t, i, L"!") || Is(s.t, i, L"New")) return false;
        if (s.t[i].t == T_ID && Op(s.t, i + 1, L"(") && !IsPure(Lo(s.t[i].s)) && !byName.count(Lo(s.t[i].s))) return false;
    }
    return true;
}

} // namespace

// ------------------------------------------------------------------ public API
void PeelChain(DecodedChain& c) { if (!c.layers.empty()) Peel(c); }

void Deobfuscate(const Document& doc, const std::vector<int>& allModules, Deobf& out) {
    out = Deobf();
    std::vector<int> modules;
    for (int m : allModules) if (doc.Get(m).kind == NK_VBA) modules.push_back(m);
    Project pj;
    Parse(doc, modules, pj);
    Interp in(pj.procs, out);
    for (size_t i = 0; i < pj.procs.size(); i++) in.byName[pj.procs[i].lname] = (int)i;

    // module level: constants are known, other variables are shared state -> unknown
    for (auto& ml : pj.moduleLevel) {
        Interp::Env env;
        for (auto& s : ml.second) {
            if (s.k != K_DIM) continue;
            bool isConst = Is(s.t, 0, L"Const") || Is(s.t, 1, L"Const");
            for (size_t k = 0; k < s.t.size(); k++) {
                if (s.t[k].t != T_ID || (k && !Op(s.t, k - 1, L",") && !(Is(s.t, k - 1, L"Dim") || Is(s.t, k - 1, L"Const") ||
                    Is(s.t, k - 1, L"Public") || Is(s.t, k - 1, L"Private") || Is(s.t, k - 1, L"Global") || Is(s.t, k - 1, L"Static")))) continue;
                if (Is(s.t, k, L"Const") || Is(s.t, k, L"Dim") || Is(s.t, k, L"WithEvents")) continue;
                std::wstring n = Lo(s.t[k].s);
                if (isConst && (Op(s.t, k + 1, L"=") || Is(s.t, k + 1, L"As"))) {
                    size_t e = k + 1;
                    while (e < s.t.size() && !Op(s.t, e, L"=")) e++;
                    size_t i = e + 1;
                    in.consts[n] = in.Expr(s.t, i, env);
                } else in.globals.insert(n);
            }
        }
    }

    // static junk detection: "Error x" behind On Error Resume Next, values that are never read
    std::map<std::wstring, int> reads;
    for (auto& p : pj.procs)
        for (auto& s : p.body) {
            if (s.k == K_DIM) continue;
            for (size_t i = 0; i < s.t.size(); i++) {
                if (s.t[i].t != T_ID || (i && Op(s.t, i - 1, L"."))) continue;
                if (s.k == K_ASSIGN && i == s.eq - 1) continue;
                reads[Lo(s.t[i].s)]++;
            }
        }
    for (auto& p : pj.procs) {
        in.curModule = p.module;
        bool resume = false;
        for (auto& s : p.body) {
            if (s.k == K_ONERROR) resume = Is(s.t, 2, L"Resume");
            else if (s.k == K_ERRJUNK && resume) in.Note(s.line, L"Junk: raises an error that 'On Error Resume Next' hides - does nothing", true);
            else if (s.k == K_ASSIGN && !reads[s.var] && s.var != p.lname && !in.globals.count(s.var) && PureRhs(s, in.byName))
                in.Note(s.line, L"Junk: the value is never used", true);
        }
    }

    // evaluate every procedure once, recording what each line builds or runs
    for (size_t i = 0; i < pj.procs.size(); i++) {
        Proc& p = pj.procs[i];
        in.budget = 400000; in.rec = true; in.lin = false;
        in.curModule = p.module; in.curProc = p.name;
        std::vector<V> args(p.params.size(), Unk());
        in.lastAssign.clear();
        in.Run((int)i, args);
        in.FlushAssign();
    }
    in.rec = false;

    // string-building functions: no parameters, only pure assignments / junk, known text result
    for (size_t i = 0; i < pj.procs.size(); i++) {
        Proc& p = pj.procs[i];
        if (!!_wcsicmp(p.kind.c_str(), L"Function") || !p.params.empty() || !reads[p.lname]) continue;
        bool pure = !p.body.empty();
        for (auto& s : p.body)
            if (!(s.k == K_ERRJUNK || s.k == K_ONERROR || s.k == K_DIM || (s.k == K_ASSIGN && PureRhs(s, in.byName)))) { pure = false; break; }
        in.budget = 400000;
        if (pure && in.CallProc((int)i, {}).k == V::STR) out.builders.insert(p.lname);
    }

    // Excel 4.0 macro sheets
    XlmEmulate(doc, out);
    ScriptEmulate(doc, out);
    for (size_t i = 0; i < doc.Nodes().size(); i++) if (doc.Nodes()[i].kind == NK_XLM) out.notesOnly.insert((int)i);

    // junk line count
    for (auto& m : out.notes) for (auto& n : m.second) if (n.second.junk) out.junkLines++;

    // strings already shown as a command are not repeated
    std::vector<DecodedString> keep;
    for (auto& s : out.strings) {
        bool dup = false;
        for (auto& c : out.chains) if (c.layers[0].text.find(s.value) != std::wstring::npos) dup = true;
        for (auto& k : keep) if (k.value == s.value) dup = true;
        if (!dup) keep.push_back(s);
    }
    out.strings.swap(keep);

    // substitution-cipher functions: Function F(s) looks each character up in one alphabet (InStr) and takes the
    // character at the same place in a second alphabet (Mid). Every F("literal") call is decoded here.
    for (auto& fp : pj.procs) {
        if (_wcsicmp(fp.kind.c_str(), L"Function") || fp.params.size() != 1) continue;
        std::vector<std::pair<std::wstring, std::wstring>> lits;               // variable, alphabet
        bool usesInStr = false, usesMid = false;
        std::wstring searchVar;
        for (auto& st : fp.body) {
            if (st.k == K_ASSIGN && st.eq + 2 == st.t.size() && st.t[st.eq + 1].t == T_STR && st.t[st.eq + 1].s.size() >= 20 && st.eq >= 1)
                lits.push_back({ Lo(st.t[st.eq - 1].s), st.t[st.eq + 1].s });
            for (size_t i = 0; i + 2 < st.t.size(); i++) {
                if (Is(st.t, i, L"InStr") && Op(st.t, i + 1, L"(")) { usesInStr = true; if (st.t[i + 2].t == T_ID && searchVar.empty()) searchVar = Lo(st.t[i + 2].s); }
                if (Is(st.t, i, L"Mid") && Op(st.t, i + 1, L"(")) usesMid = true;
            }
        }
        if (!usesInStr || !usesMid || lits.size() != 2 || lits[0].second.size() != lits[1].second.size()) continue;
        std::wstring from = lits[0].second, to = lits[1].second;
        if (searchVar == lits[1].first) std::swap(from, to);
        else if (searchVar != lits[0].first) continue;
        std::set<std::wstring> seen;
        auto scan = [&](const Stmt& st, const std::wstring& where) {
            for (size_t i = 0; i + 3 < st.t.size(); i++) {
                if (!(Is(st.t, i, fp.name.c_str()) && Op(st.t, i + 1, L"(") && st.t[i + 2].t == T_STR && Op(st.t, i + 3, L")"))) continue;
                if (i && Op(st.t, i - 1, L".")) continue;
                std::wstring dec;
                for (wchar_t c : st.t[i + 2].s) { size_t q = from.find(c); dec += q == std::wstring::npos ? c : to[q]; }
                if (dec.empty() || !seen.insert(dec).second) continue;
                DecodedChain ch;
                ch.module = fp.module; ch.line = (int)st.line + 1; ch.proc = where; ch.pieces = 1;
                ch.sink = L"string";
                for (size_t k = i; k-- > 1;) if (st.t[k].t == T_ID && Op(st.t, k - 1, L".")) { ch.sink = st.t[k].s; break; }
                ch.layers.push_back({ L"Value of the expression (scrambled)", st.t[i + 2].s });
                ch.layers.push_back({ L"Substitution cipher decoded (function " + fp.name + L" swaps each character for the one at the same place in a second alphabet)", dec });
                Peel(ch);
                out.chains.push_back(ch);
            }
        };
        for (auto& pr : pj.procs) if (&pr != &fp) for (auto& st : pr.body) scan(st, pr.name);
        for (auto& ml : pj.moduleLevel) for (auto& st : ml.second) scan(st, L"");
    }

    // names: random-looking identifiers, readable replacements when most of the project is scrambled
    struct Name { std::wstring orig; int order; int kind; };      // kind: 0 Sub, 1 Function, 2 builder, 3 param, 4 var, 5 unset
    std::map<std::wstring, Name> names;
    int order = 0;
    auto addName = [&](const std::wstring& n, int kind) { std::wstring l = Lo(n); if (!names.count(l)) names[l] = { n, order++, kind }; };
    for (auto& p : pj.procs) {
        bool keepName = p.name.find(L'_') != std::wstring::npos || !_wcsicmp(p.name.c_str(), L"AutoOpen") || !_wcsicmp(p.name.c_str(), L"AutoExec") ||
                        !_wcsicmp(p.name.c_str(), L"AutoClose") || !_wcsicmp(p.name.c_str(), L"AutoNew") || !_wcsicmp(p.name.c_str(), L"AutoExit");
        if (!keepName) addName(p.name, out.builders.count(p.lname) ? 2 : !_wcsicmp(p.kind.c_str(), L"Function") ? 1 : 0);
    }
    for (auto& p : pj.procs) {
        for (auto& pa : p.params) addName(pa, 3);
        for (auto& s : p.body) {
            if (s.k == K_ASSIGN || s.k == K_FOR) addName(s.k == K_FOR ? s.t[1].s : s.t[s.eq - 1].s, 4);
            if (s.k == K_DIM)
                for (size_t k = 1; k < s.t.size(); k++)
                    if (s.t[k].t == T_ID && (Op(s.t, k - 1, L",") || Is(s.t, k - 1, L"Dim") || Is(s.t, k - 1, L"Const") || Is(s.t, k - 1, L"Static")))
                        addName(s.t[k].s, 4);
        }
    }
    for (auto& ml : pj.moduleLevel)
        for (auto& s : ml.second)
            if (s.k == K_DIM)
                for (size_t k = 1; k < s.t.size(); k++)
                    if (s.t[k].t == T_ID && !Is(s.t, k, L"Const") && (Op(s.t, k - 1, L",") || Is(s.t, k - 1, L"Dim") || Is(s.t, k - 1, L"Const") ||
                        Is(s.t, k - 1, L"Public") || Is(s.t, k - 1, L"Private") || Is(s.t, k - 1, L"Global")))
                        addName(s.t[k].s, 4);
    // read but never set anywhere: Empty filler variables (or VBA / Office globals, which are kept)
    static const wchar_t* kKnown[] = { L"activedocument", L"activeworkbook", L"activesheet", L"activecell", L"activewindow", L"application",
        L"thisdocument", L"thisworkbook", L"selection", L"documents", L"workbooks", L"worksheets", L"sheets", L"cells", L"range", L"err",
        L"debug", L"now", L"date", L"time", L"timer", L"environ", L"vbhide", L"vbnormalfocus", L"vbminimizedfocus", L"vbmaximizedfocus",
        L"vbnormalnofocus", L"vbminimizednofocus", L"vbbinarycompare", L"vbtextcompare", L"vbyes", L"vbno", L"vbok", L"vbcancel",
        L"vbokonly", L"vbyesno", L"vbcritical", L"vbinformation", L"vbexclamation", L"vbquestion", L"vbstring", L"vbinteger", L"vblong",
        L"userform", L"me", L"vbe", L"customdocumentproperties", L"builtindocumentproperties", L"content", L"shapes", L"tables",
        L"paragraphs", L"variables", L"forms", L"msgbox", L"doevents", L"randomize", L"rnd", L"beep", L"kill", L"close", L"print", L"open",
        L"call", L"to", L"then", L"step", L"is", L"mod", L"and", L"or", L"not", L"xor", L"as", L"new", L"byval", L"byref", L"optional",
        L"paramarray", L"else", L"elseif", L"each", L"in", L"until", L"while", L"loop", L"wend", L"next", L"resume", L"goto", L"error",
        L"on", L"exit", L"end", L"sub", L"function", L"property", L"let", L"set", L"get", L"dim", L"redim", L"preserve", L"const",
        L"static", L"private", L"public", L"global", L"with", L"select", L"case", L"if", L"do", L"for", L"string", L"long", L"integer",
        L"variant", L"object", L"boolean", L"byte", L"double", L"single", L"currency", L"date", L"longlong", L"longptr", L"any",
        L"output", L"input", L"append", L"binary", L"random", L"access", L"read", L"write", L"lock", L"shared", L"like", L"typeof",
        L"declare", L"lib", L"alias", L"ptrsafe", L"type", L"enum", L"implements", L"event", L"raiseevent", L"withevents", L"attribute",
        L"option", L"explicit", L"compare", L"text", L"base", L"stop", L"lset", L"rset", L"erase", L"nothing", L"empty", L"null", nullptr };
    auto known = [&](const std::wstring& l) {
        if (in.consts.count(l) || in.byName.count(l) || IsPure(l) || !l.compare(0, 2, L"vb") || !l.compare(0, 2, L"wd") || !l.compare(0, 2, L"xl") || !l.compare(0, 3, L"mso"))
            return true;
        for (int k = 0; kKnown[k]; k++) if (l == kKnown[k]) return true;
        return false;
    };
    std::vector<std::wstring> unset;
    for (auto& p : pj.procs)
        for (auto& s : p.body) {
            if (s.k == K_DIM) continue;
            for (size_t i = 0; i < s.t.size(); i++) {
                if (s.t[i].t != T_ID || (i && Op(s.t, i - 1, L".")) || Op(s.t, i + 1, L"(") || Op(s.t, i + 1, L".") || Op(s.t, i + 1, L":=")) continue;
                std::wstring l = Lo(s.t[i].s);
                if (names.count(l) || known(l) || s.t[i].s.size() < 4) continue;
                if (std::find(unset.begin(), unset.end(), s.t[i].s) == unset.end()) unset.push_back(s.t[i].s);
            }
        }
    for (auto& u : unset) if (LooksRandom(u)) addName(u, 5);
    for (auto& n : names) { out.names++; if (LooksRandom(n.second.orig)) out.randomNames++; }
    bool scrambled = out.randomNames >= 5 && out.randomNames * 2 >= out.names;
    if (scrambled) for (auto& u : unset) addName(u, 5);       // mostly scrambled: every unset filler gets a name
    if (scrambled) {
        std::vector<const Name*> ord;
        for (auto& n : names) ord.push_back(&n.second);
        std::sort(ord.begin(), ord.end(), [](const Name* a, const Name* b) { return a->order < b->order; });
        static const wchar_t* prefix[] = { L"Sub", L"Func", L"StrPart", L"arg", L"var", L"unset" };
        int count[6] = {};
        for (const Name* n : ord) {
            wchar_t b[32];
            swprintf(b, 32, n->kind == 4 ? L"%s%03d" : L"%s%02d", prefix[n->kind], ++count[n->kind]);
            out.rename[Lo(n->orig)] = b;
        }
    }
}

std::wstring RenameLine(const std::wstring& line, const std::map<std::wstring, std::wstring>& ren) {
    if (ren.empty()) return line;
    std::wstring r;
    size_t i = 0, n = line.size();
    while (i < n) {
        wchar_t c = line[i];
        if (c == L'\'') { r += line.substr(i); break; }
        if (c == L'"') { size_t s = i++; while (i < n) { if (line[i] == L'"') { if (i + 1 < n && line[i + 1] == L'"') { i += 2; continue; } i++; break; } i++; } r += line.substr(s, i - s); continue; }
        if (iswalpha(c) || c == L'_') {
            size_t s = i;
            while (i < n && (iswalnum(line[i]) || line[i] == L'_')) i++;
            std::wstring w = line.substr(s, i - s);
            if (r.empty() && !_wcsicmp(w.c_str(), L"Rem")) { r += line.substr(s); break; }
            size_t p = r.find_last_not_of(L' ');
            bool member = p != std::wstring::npos && r[p] == L'.' && !(p > 0 && iswdigit(r[p - 1]));
            auto f = ren.find(Lo(w));
            r += (!member && f != ren.end()) ? f->second : w;
            continue;
        }
        if (iswdigit(c)) { size_t s = i; while (i < n && (iswalnum(line[i]) || line[i] == L'.')) i++; r += line.substr(s, i - s); continue; }
        r += c; i++;
    }
    return r;
}

std::wstring RenameWords(const std::wstring& text, const std::map<std::wstring, std::wstring>& ren) {
    if (ren.empty()) return text;
    std::wstring r;
    size_t i = 0, n = text.size();
    while (i < n) {
        if (text[i] == L'"') {                                  // quoted values stay as they are
            size_t e = text.find(L'"', i + 1);
            if (e == std::wstring::npos) e = n - 1;
            r += text.substr(i, e - i + 1); i = e + 1; continue;
        }
        if (iswalpha(text[i]) || text[i] == L'_') {
            size_t s = i;
            while (i < n && (iswalnum(text[i]) || text[i] == L'_')) i++;
            std::wstring w = text.substr(s, i - s);
            auto f = ren.find(Lo(w));
            r += f != ren.end() ? f->second : w;
            continue;
        }
        r += text[i++];
    }
    return r;
}

std::wstring DecodedText(const Deobf& d, const Document& doc) {
    std::wstring s;
    auto where = [&](int m, int line) { return (m >= 0 ? doc.Get(m).name : std::wstring(L"?")) + L" line " + std::to_wstring(line); };
    auto isXlm = [&](int m) { return m >= 0 && doc.Get(m).kind == NK_XLM; };
    s += L"' Decoded without running anything: string expressions were evaluated and each hidden layer peeled off.\n";
    bool xlm = false;
    for (auto& n : doc.Nodes()) if (n.kind == NK_XLM) xlm = true;
    if (xlm) s += L"' Excel 4.0 macros were followed from their start cell; commands such as EXEC, CALL and FORMULA were only recorded.\n";
    if (d.chains.empty() && d.strings.empty()) s += L"' No hidden commands were found.\n";
    int k = 0;
    for (auto& c : d.chains) {
        s += L"\n== Command " + std::to_wstring(++k) + L": " + c.sink + (isXlm(c.module) ? L" at " : L" in ") + c.proc + L" (" + where(c.module, c.line) + L")";
        if (c.pieces > 1) s += L", built from " + std::to_wstring(c.pieces) + L" pieces";
        s += L"\n";
        for (size_t i = 0; i < c.layers.size(); i++) {
            s += L"\n-- Layer " + std::to_wstring(i + 1) + L": " + c.layers[i].title + L"\n";
            s += c.layers[i].text + L"\n";
        }
    }
    if (!d.strings.empty()) {
        s += L"\n== Other built strings\n";
        for (auto& x : d.strings) s += L"\n-- " + where(x.module, x.line) + L"\n" + x.value + L"\n";
    }
    if (d.junkLines) s += L"\n' " + std::to_wstring(d.junkLines) + L" junk line(s) that do nothing (View > Hide junk lines).\n";
    if (!d.rename.empty()) s += L"' " + std::to_wstring(d.randomNames) + L" of " + std::to_wstring(d.names) + L" names look random (View > Readable names).\n";
    return s;
}
