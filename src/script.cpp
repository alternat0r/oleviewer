// script.cpp - static reading of dropped scripts (JScript, VBScript, HTA/WSF): string building, split/join,
// replace, character codes, COM object names built from pieces, and the calls that start programs.
// Nothing is run: only strings and numbers are evaluated; WScript.Shell.Run, Exec, Shell.Application and
// WMI Win32_Process.Create are recorded as commands.
#define NOMINMAX
#include <windows.h>
#include "deobf.h"
#include "render.h"
#include "shellcode.h"
#include <cwctype>
#include <cmath>
#include <algorithm>
#include <map>

namespace {

std::wstring Lw(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }

struct SV {
    enum K { UNK, STR, NUM, ARR, OBJ, RE } k = UNK;
    std::wstring s;                    // string value / object kind / regex source
    double n = 0;
    std::vector<std::wstring> a;       // array items; for RE: a[0] = flags
    int pieces = 0;
};
SV Str(const std::wstring& s, int p = 1) { SV v; v.k = SV::STR; v.s = s; v.pieces = p; return v; }
SV Num(double d) { SV v; v.k = SV::NUM; v.n = d; return v; }
SV Obj(const std::wstring& s) { SV v; v.k = SV::OBJ; v.s = s; return v; }
std::wstring NumText(double d) {
    wchar_t b[64];
    if (d == std::floor(d) && std::fabs(d) < 1e15) swprintf(b, 64, L"%.0f", d); else swprintf(b, 64, L"%.15g", d);
    return b;
}
bool AsStr(const SV& v, std::wstring& s) {
    if (v.k == SV::STR) { s = v.s; return true; }
    if (v.k == SV::NUM) { s = NumText(v.n); return true; }
    return false;
}

enum { T_END, T_ID, T_STR, T_NUM, T_PUNCT, T_RE, T_NL };
struct Tok { int t = T_END; std::wstring s, flags; double n = 0; int line = 1; };

std::vector<Tok> Lex(const std::wstring& x, bool vbs, int line0) {
    std::vector<Tok> r;
    size_t i = 0, n = x.size();
    int line = line0;
    auto push = [&](int t, const std::wstring& s) { Tok k; k.t = t; k.s = s; k.line = line; r.push_back(k); };
    while (i < n) {
        wchar_t c = x[i];
        if (c == L'\n') {
            if (vbs) { if (!r.empty() && r.back().t == T_PUNCT && r.back().s == L"_") r.pop_back(); else if (r.empty() || r.back().t != T_NL) push(T_NL, L""); }
            line++; i++; continue;
        }
        if (c == L' ' || c == L'\t' || c == L'\r' || c == 0xFEFF) { i++; continue; }
        if (vbs ? c == L'\'' : (c == L'/' && i + 1 < n && x[i + 1] == L'/')) { while (i < n && x[i] != L'\n') i++; continue; }
        if (!vbs && c == L'/' && i + 1 < n && x[i + 1] == L'*') {
            i += 2;
            while (i + 1 < n && !(x[i] == L'*' && x[i + 1] == L'/')) { if (x[i] == L'\n') line++; i++; }
            i += 2; continue;
        }
        if (c == L'"' || (!vbs && (c == L'\'' || c == L'`'))) {
            wchar_t q = c; std::wstring s; i++;
            while (i < n) {
                wchar_t d = x[i];
                if (vbs) { if (d == L'"') { if (i + 1 < n && x[i + 1] == L'"') { s += L'"'; i += 2; continue; } break; } if (d == L'\n') break; s += d; i++; continue; }
                if (d == q) break;
                if (d == L'\\' && i + 1 < n) {
                    wchar_t e = x[i + 1]; i += 2;
                    if (e == L'n') s += L'\n'; else if (e == L'r') s += L'\r'; else if (e == L't') s += L'\t'; else if (e == L'0') s += L'\0';
                    else if (e == L'x' && i + 2 <= n) { s += (wchar_t)wcstoul(x.substr(i, 2).c_str(), nullptr, 16); i += 2; }
                    else if (e == L'u' && i + 4 <= n) { s += (wchar_t)wcstoul(x.substr(i, 4).c_str(), nullptr, 16); i += 4; }
                    else if (e == L'\n') line++;
                    else s += e;
                    continue;
                }
                if (d == L'\n') line++;
                s += d; i++;
            }
            i++;
            push(T_STR, s);
            continue;
        }
        if (iswdigit(c) || (c == L'.' && i + 1 < n && iswdigit(x[i + 1]))) {
            size_t s = i;
            if (c == L'0' && i + 1 < n && (x[i + 1] == L'x' || x[i + 1] == L'X')) { i += 2; while (i < n && iswxdigit(x[i])) i++; }
            else while (i < n && (iswdigit(x[i]) || x[i] == L'.')) i++;
            Tok k; k.t = T_NUM; k.line = line; k.n = wcstod(x.substr(s, i - s).c_str(), nullptr);
            if (x[s] == L'0' && i - s > 2 && (x[s + 1] == L'x' || x[s + 1] == L'X')) k.n = (double)wcstoul(x.substr(s + 2, i - s - 2).c_str(), nullptr, 16);
            r.push_back(k);
            continue;
        }
        if (iswalpha(c) || c == L'_' || c == L'$') {
            size_t s = i;
            while (i < n && (iswalnum(x[i]) || x[i] == L'_' || x[i] == L'$')) i++;
            std::wstring w = x.substr(s, i - s);
            if (vbs && Lw(w) == L"rem" && (r.empty() || r.back().t == T_NL)) { while (i < n && x[i] != L'\n') i++; continue; }
            push(T_ID, w);
            continue;
        }
        if (!vbs && c == L'/') {
            bool re = r.empty() || (r.back().t == T_PUNCT && std::wstring(L")]}").find(r.back().s) == std::wstring::npos) ||
                      (r.back().t == T_ID && (r.back().s == L"return" || r.back().s == L"typeof"));
            if (re) {
                size_t s = ++i; bool cls = false;
                while (i < n && x[i] != L'\n' && (x[i] != L'/' || cls)) { if (x[i] == L'\\') i++; else if (x[i] == L'[') cls = true; else if (x[i] == L']') cls = false; i++; }
                Tok k; k.t = T_RE; k.s = x.substr(s, i - s); k.line = line; i++;
                while (i < n && iswalpha(x[i])) k.flags += x[i++];
                r.push_back(k);
                continue;
            }
        }
        static const wchar_t* two[] = { L"+=", L"==", L"!=", L"<=", L">=", L"&&", L"||", L"=>", L"<>", L"++", L"--", nullptr };
        bool done = false;
        for (int k = 0; two[k] && !done; k++) if (i + 1 < n && x[i] == two[k][0] && x[i + 1] == two[k][1]) {
            if (r.size() >= 0 && !(vbs && std::wstring(two[k]) == L"&&")) { push(T_PUNCT, two[k]); i += 2; done = true; }
        }
        if (done) continue;
        push(T_PUNCT, std::wstring(1, c));
        i++;
    }
    Tok e; e.t = T_END; e.line = line; r.push_back(e);
    return r;
}

struct Env {
    const Document* doc = nullptr;
    int node = -1;
    std::wstring file;
    bool vbs = false;
    std::map<std::wstring, SV> vars;
    Deobf* out = nullptr;
    ScriptFacts* facts = nullptr;
    long budget = 2000000;
    int depth = 0;
};

class Interp {
public:
    Env& E;
    std::vector<Tok> t;
    size_t i = 0;
    Interp(Env& e, std::vector<Tok> tk) : E(e), t(std::move(tk)) {}

    const Tok& Cur() const { return t[std::min(i, t.size() - 1)]; }
    bool End() const { return Cur().t == T_END; }
    bool Is(const wchar_t* p) const { return Cur().t == T_PUNCT && Cur().s == p; }
    bool IsId(const wchar_t* w) const { return Cur().t == T_ID && (E.vbs ? Lw(Cur().s) == w : Cur().s == w); }
    std::wstring Key(const std::wstring& n) const { return E.vbs ? Lw(n) : n; }

    // ---------- values
    SV Concat(const SV& a, const SV& b) {
        if (a.k == SV::NUM && b.k == SV::NUM && !E.vbs) return Num(a.n + b.n);
        std::wstring x, y;
        if (!AsStr(a, x) || !AsStr(b, y)) return SV();
        return Str(x + y, a.pieces + b.pieces);
    }
    SV Expr() {
        SV a = Unary();
        while (!End() && (E.vbs ? (Is(L"&") || Is(L"+")) : Is(L"+"))) { i++; SV b = Unary(); a = Concat(a, b); }
        return a;
    }
    SV Unary() {
        if (Is(L"-")) { i++; SV v = Unary(); return v.k == SV::NUM ? Num(-v.n) : SV(); }
        if (Is(L"!")) { i++; Unary(); return SV(); }
        if (IsId(L"typeof") || IsId(L"not")) { i++; Unary(); return SV(); }
        if (IsId(L"new")) return NewExpr();
        return Postfix(Primary());
    }
    SV NewExpr() {
        i++;
        if (Cur().t != T_ID) return SV();
        std::wstring cls = Cur().s; i++;
        std::vector<SV> args;
        if (Is(L"(")) args = Args();
        if (Lw(cls) == L"activexobject") return MakeObject(args.empty() ? SV() : args[0]);
        return SV();
    }
    SV Primary() {
        const Tok& k = Cur();
        if (k.t == T_STR) { i++; return Str(k.s); }
        if (k.t == T_NUM) { i++; return Num(k.n); }
        if (k.t == T_RE) { SV v; v.k = SV::RE; v.s = k.s; v.a.push_back(k.flags); i++; return v; }
        if (Is(L"(")) { i++; SV v = Expr(); if (Is(L")")) i++; return v; }
        if (Is(L"[")) {
            i++; SV v; v.k = SV::ARR;
            while (!End() && !Is(L"]")) {
                SV e = Expr(); std::wstring s;
                v.a.push_back(AsStr(e, s) ? s : L"");
                if (Is(L",")) i++; else if (!Is(L"]")) { if (!End()) i++; }
            }
            if (Is(L"]")) i++;
            return v;
        }
        if (k.t == T_ID) {
            std::wstring name = k.s; i++;
            std::wstring lname = Lw(name);
            if (lname == L"null" || lname == L"undefined" || lname == L"nothing" || lname == L"empty") return SV();
            if (lname == L"true" || lname == L"false") return Num(lname == L"true");
            if (Is(L"(")) { std::vector<SV> args = Args(); return Global(lname, args); }
            auto v = E.vars.find(Key(name));
            if (v != E.vars.end()) return v->second;
            if (lname == L"string" || lname == L"wscript" || lname == L"math" || lname == L"json") return Obj(L"global:" + lname);
        }
        return SV();
    }
    std::vector<SV> Args() {
        std::vector<SV> a;
        if (!Is(L"(")) return a;
        i++;
        while (!End() && !Is(L")")) {
            size_t before = i;
            if (Is(L",")) { a.push_back(SV()); i++; continue; }
            a.push_back(Expr());
            if (Is(L",")) i++;
            else if (!Is(L")")) { while (!End() && !Is(L")") && !Is(L",")) i++; if (Is(L",")) i++; }
            if (i == before) i++;
        }
        if (Is(L")")) i++;
        return a;
    }
    SV Postfix(SV base) {
        while (!End()) {
            if (Is(L".")) {
                i++;
                if (Cur().t != T_ID) break;
                std::wstring name = Cur().s; i++;
                if (Is(L"(")) { std::vector<SV> args = Args(); base = Method(base, name, args); }
                else base = Prop(base, name);
            } else if (Is(L"[") && base.k == SV::ARR) {
                i++; SV ix = Expr(); if (Is(L"]")) i++;
                base = ix.k == SV::NUM && ix.n >= 0 && (size_t)ix.n < base.a.size() ? Str(base.a[(size_t)ix.n]) : SV();
            } else break;
        }
        return base;
    }

    // ---------- objects and functions
    SV MakeObject(const SV& arg) {
        std::wstring s;
        if (!AsStr(arg, s)) { E.facts->eval = E.facts->eval; return SV(); }
        std::wstring l = Lw(s);
        if (arg.pieces >= 2) E.facts->pieceNames = true;
        if (std::find(E.facts->objects.begin(), E.facts->objects.end(), s) == E.facts->objects.end()) E.facts->objects.push_back(s);
        return Obj(l);
    }
    SV Prop(const SV& b, const std::wstring& name) {
        std::wstring n = Lw(name);
        if (n == L"length") { if (b.k == SV::STR) return Num((double)b.s.size()); if (b.k == SV::ARR) return Num((double)b.a.size()); }
        if (n == L"scriptfullname" || n == L"fullname") return Str(L"C:\\Users\\User\\AppData\\Local\\Temp\\" + E.file);
        return SV();
    }
    bool RegexLiteral(const SV& re, std::wstring& lit, bool& global) {
        lit.clear();
        for (size_t k = 0; k < re.s.size(); k++) {
            wchar_t c = re.s[k];
            if (c == L'\\' && k + 1 < re.s.size()) {
                wchar_t e = re.s[++k];
                if (wcschr(L"dDwWsSbB", e)) return false;
                lit += e == L'n' ? L'\n' : e == L'r' ? L'\r' : e == L't' ? L'\t' : e;
            } else if (wcschr(L"[](){}*+?|^$.", c)) return false;
            else lit += c;
        }
        global = re.a.size() && re.a[0].find(L'g') != std::wstring::npos;
        return true;
    }
    static std::wstring ReplaceAll(const std::wstring& s, const std::wstring& a, const std::wstring& b, bool all) {
        if (a.empty()) return s;
        std::wstring r;
        for (size_t p = 0;;) {
            size_t q = s.find(a, p);
            if (q == std::wstring::npos) { r += s.substr(p); break; }
            r += s.substr(p, q - p) + b; p = q + a.size();
            if (!all) { r += s.substr(p); break; }
        }
        return r;
    }
    SV Method(SV b, const std::wstring& rawName, std::vector<SV>& a) {
        if (--E.budget < 0) return SV();
        std::wstring m = Lw(rawName), s, t2;
        auto arg = [&](size_t k) { return k < a.size() ? a[k] : SV(); };
        if (b.k == SV::STR) {
            if (m == L"split") {
                SV d = arg(0); SV r; r.k = SV::ARR;
                if (d.k == SV::STR || d.k == SV::NUM) {
                    std::wstring sep; AsStr(d, sep);
                    if (sep.empty()) { for (wchar_t c : b.s) r.a.push_back(std::wstring(1, c)); }
                    else for (size_t p = 0;;) { size_t q = b.s.find(sep, p); if (q == std::wstring::npos) { r.a.push_back(b.s.substr(p)); break; } r.a.push_back(b.s.substr(p, q - p)); p = q + sep.size(); }
                    r.pieces = b.pieces;
                    return r;
                }
                if (d.k == SV::RE) { std::wstring lit; bool g; if (RegexLiteral(d, lit, g) && !lit.empty()) { SV sep = Str(lit); std::vector<SV> aa{ sep }; return Method(b, L"split", aa); } }
                return SV();
            }
            if (m == L"replace") {
                SV x = arg(0), y = arg(1); std::wstring from, to; bool all = false;
                if (x.k == SV::RE) { if (!RegexLiteral(x, from, all)) return SV(); } else if (!AsStr(x, from)) return SV();
                if (!AsStr(y, to)) return SV();
                return Str(ReplaceAll(b.s, from, to, all), b.pieces);
            }
            if (m == L"tostring" || m == L"valueof" || m == L"trim") return m == L"trim" ? Str(Trim(b.s), b.pieces) : b;
            if (m == L"tolowercase") return Str(Lw(b.s), b.pieces);
            if (m == L"touppercase") { std::wstring u = b.s; for (auto& c : u) c = (wchar_t)towupper(c); return Str(u, b.pieces); }
            if (m == L"charat") { double d; SV x = arg(0); if (x.k != SV::NUM) return SV(); d = x.n; return d >= 0 && (size_t)d < b.s.size() ? Str(std::wstring(1, b.s[(size_t)d]), b.pieces) : Str(L""); }
            if (m == L"charcodeat") { SV x = arg(0); if (x.k != SV::NUM) return SV(); return x.n >= 0 && (size_t)x.n < b.s.size() ? Num(b.s[(size_t)x.n]) : SV(); }
            if (m == L"substr" || m == L"substring" || m == L"slice") {
                SV x = arg(0), y = arg(1);
                if (x.k != SV::NUM) return SV();
                double st = x.n, len = (double)b.s.size();
                if (st < 0) st = m == L"substring" ? 0 : std::max(0.0, len + st);
                st = std::min(st, len);
                double en = len;
                if (y.k == SV::NUM) { en = m == L"substr" ? st + y.n : y.n; if (en < 0) en = m == L"slice" ? std::max(0.0, len + en) : 0; en = std::min(en, len); }
                else if (y.k != SV::UNK) return SV();
                if (m == L"substring" && en < st) std::swap(st, en);
                return en > st ? Str(b.s.substr((size_t)st, (size_t)(en - st)), b.pieces) : Str(L"");
            }
            if (m == L"concat") { SV r = b; for (auto& x : a) r = Concat(r, x); return r; }
            return SV();
        }
        if (b.k == SV::ARR) {
            if (m == L"join") {
                std::wstring sep = L","; SV d = arg(0);
                if (a.size() && !AsStr(d, sep)) return SV();
                std::wstring r;
                for (size_t k = 0; k < b.a.size(); k++) r += (k ? sep : L"") + b.a[k];
                return Str(r, std::max(b.pieces, (int)b.a.size()));
            }
            if (m == L"reverse") { SV r = b; std::reverse(r.a.begin(), r.a.end()); return r; }
            return SV();
        }
        if (b.k == SV::OBJ) return ObjMethod(b, m, a);
        if (b.k == SV::UNK && (m == L"run" || m == L"exec")) { if (a.size()) RecordSink(L"." + rawName, a[0], a.size() > 1 ? &a[1] : nullptr); return SV(); }
        return SV();
    }
    static std::wstring Trim(const std::wstring& s) {
        size_t x = s.find_first_not_of(L" \t\r\n"), y = s.find_last_not_of(L" \t\r\n");
        return x == std::wstring::npos ? L"" : s.substr(x, y - x + 1);
    }
    void RecordSink(const std::wstring& sink, const SV& cmd, const SV* style) {
        std::wstring c;
        if (style && style->k == SV::NUM && style->n == 0) E.facts->hidden = true;
        if (!AsStr(cmd, c) || c.empty()) return;
        for (auto& ch : E.out->chains) if (ch.module == E.node && ch.layers[0].text == c && ch.sink == sink) return;
        DecodedChain ch;
        ch.module = E.node; ch.line = Cur().line; ch.proc = E.file; ch.sink = sink; ch.pieces = cmd.pieces;
        ch.layers.push_back({ L"Script evaluated (strings joined, split/join, replace and character codes applied)", c });
        PeelChain(ch);
        E.out->chains.push_back(ch);
    }
    void RecordString(const std::wstring& v) {
        for (auto& s : E.out->strings) if (s.module == E.node && s.value == v) return;
        E.out->strings.push_back({ E.node, Cur().line, v });
    }
    SV ObjMethod(const SV& b, const std::wstring& m, std::vector<SV>& a) {
        const std::wstring& k = b.s;
        auto arg = [&](size_t n) { return n < a.size() ? a[n] : SV(); };
        std::wstring s;
        if (k.find(L"global:string") == 0 && m == L"fromcharcode") {
            std::wstring r;
            for (auto& x : a) { if (x.k != SV::NUM) return SV(); r += (wchar_t)(int)x.n; }
            return Str(r, (int)a.size());
        }
        if (k == L"global:wscript" && m == L"createobject") return MakeObject(arg(0));
        if (k == L"global:wscript" && (m == L"sleep" || m == L"echo")) return SV();
        if (k.find(L"wscript.shell") != std::wstring::npos) {
            if (m == L"run") { RecordSink(L"WScript.Shell.Run", arg(0), a.size() > 1 ? &a[1] : nullptr); return Num(0); }
            if (m == L"exec") { RecordSink(L"WScript.Shell.Exec", arg(0), nullptr); return SV(); }
            if (m == L"expandenvironmentstrings") { if (AsStr(arg(0), s)) return Str(s, arg(0).pieces); return SV(); }
            if (m == L"regwrite") { if (AsStr(arg(0), s)) RecordString(L"Registry value written: " + s); return SV(); }
            return SV();
        }
        if (k.find(L"shell.application") != std::wstring::npos && m == L"shellexecute") {
            std::wstring f, p;
            if (!AsStr(arg(0), f)) return SV();
            AsStr(arg(1), p);
            SV c = Str(p.empty() ? f : f + L" " + p, arg(0).pieces + arg(1).pieces);
            RecordSink(L"Shell.Application.ShellExecute", c, a.size() > 4 ? &a[4] : nullptr);
            return SV();
        }
        if (k.find(L"winmgmts") == 0 || k.find(L"wmi:") == 0 || k.find(L"swbemservices") != std::wstring::npos) {
            E.facts->wmi = true;
            if (m == L"get" || m == L"execquery") { if (AsStr(arg(0), s)) return Obj(L"wmi:" + Lw(s)); return Obj(L"wmi:"); }
            if (m == L"spawninstance_") return Obj(k + L":instance");
            if (m == L"create" && k.find(L"win32_process") != std::wstring::npos && k.find(L"startup") == std::wstring::npos) {
                SV c = arg(0);
                if (c.k == SV::STR) RecordSink(L"WMI Win32_Process.Create", c, nullptr);
                return SV();
            }
            return SV();
        }
        if ((k.find(L"xmlhttp") != std::wstring::npos || k.find(L"winhttp") != std::wstring::npos) && m == L"open") {
            if (AsStr(arg(1), s)) RecordString(L"HTTP request: " + s);
            return SV();
        }
        if (k.find(L"adodb.stream") != std::wstring::npos && m == L"savetofile") { if (AsStr(arg(0), s)) RecordString(L"File saved: " + s); return SV(); }
        if (k.find(L"filesystemobject") != std::wstring::npos && (m == L"createtextfile" || m == L"opentextfile")) { if (AsStr(arg(0), s)) RecordString(L"File written: " + s); return SV(); }
        if (m == L"run" || m == L"exec") { if (a.size()) RecordSink(L"." + m, a[0], a.size() > 1 ? &a[1] : nullptr); }
        return SV();
    }
    static std::wstring Unescape(const std::wstring& s) {
        std::wstring r;
        for (size_t k = 0; k < s.size(); k++) {
            if (s[k] == L'%' && k + 5 < s.size() + 0 && s[k + 1] == L'u' && iswxdigit(s[k + 2])) { r += (wchar_t)wcstoul(s.substr(k + 2, 4).c_str(), nullptr, 16); k += 5; }
            else if (s[k] == L'%' && k + 2 < s.size() + 0 && iswxdigit(s[k + 1]) && iswxdigit(s[k + 2])) { r += (wchar_t)wcstoul(s.substr(k + 1, 2).c_str(), nullptr, 16); k += 2; }
            else r += s[k];
        }
        return r;
    }
    void Eval(const std::wstring& code) {
        if (E.depth >= 4 || code.empty()) return;
        E.facts->eval = true;
        Env& e = E; e.depth++;
        Interp sub(e, Lex(code, e.vbs, Cur().line));
        sub.Run();
        e.depth--;
    }
    SV Global(const std::wstring& n, std::vector<SV>& a) {
        auto arg = [&](size_t k) { return k < a.size() ? a[k] : SV(); };
        std::wstring s, t2;
        if (n == L"eval" || n == L"execute" || n == L"executeglobal") { if (AsStr(arg(0), s)) Eval(s); return SV(); }
        if (n == L"createobject" || n == L"activexobject" || n == L"getobject") {
            if (n == L"getobject" && AsStr(arg(0), s)) { E.facts->wmi = E.facts->wmi || Lw(s).find(L"winmgmts") == 0; if (arg(0).pieces >= 2) E.facts->pieceNames = true; return Obj(Lw(s)); }
            return MakeObject(arg(0));
        }
        if (n == L"chr" || n == L"chrw" || n == L"chrb") { SV x = arg(0); return x.k == SV::NUM ? Str(std::wstring(1, (wchar_t)(int)x.n)) : SV(); }
        if (n == L"unescape" || n == L"decodeuricomponent") { if (AsStr(arg(0), s)) return Str(Unescape(s), arg(0).pieces); return SV(); }
        if (n == L"string" || n == L"cstr") { if (AsStr(arg(0), s)) return Str(s, arg(0).pieces); return SV(); }
        if (n == L"strreverse") { if (AsStr(arg(0), s)) { std::reverse(s.begin(), s.end()); return Str(s, arg(0).pieces); } return SV(); }
        if (n == L"lcase") { if (AsStr(arg(0), s)) return Str(Lw(s), arg(0).pieces); return SV(); }
        if (n == L"ucase") { if (AsStr(arg(0), s)) { for (auto& c : s) c = (wchar_t)towupper(c); return Str(s, arg(0).pieces); } return SV(); }
        if (n == L"trim") { if (AsStr(arg(0), s)) return Str(Trim(s), arg(0).pieces); return SV(); }
        if (n == L"len") { if (AsStr(arg(0), s)) return Num((double)s.size()); return SV(); }
        if (n == L"asc") { if (AsStr(arg(0), s) && !s.empty()) return Num(s[0]); return SV(); }
        if (n == L"space") { SV x = arg(0); return x.k == SV::NUM && x.n >= 0 && x.n < 10000 ? Str(std::wstring((size_t)x.n, L' ')) : SV(); }
        if (n == L"replace") {
            std::wstring x, y, z;
            if (!AsStr(arg(0), x) || !AsStr(arg(1), y) || !AsStr(arg(2), z)) return SV();
            return Str(ReplaceAll(x, y, z, true), arg(0).pieces);
        }
        if (n == L"split") {
            std::wstring x, d = L" ";
            if (!AsStr(arg(0), x)) return SV();
            if (a.size() > 1 && !AsStr(arg(1), d)) return SV();
            std::vector<SV> aa{ Str(d) };
            return Method(Str(x, arg(0).pieces), L"split", aa);
        }
        if (n == L"join") {
            SV x = arg(0);
            if (x.k != SV::ARR) return SV();
            std::vector<SV> aa; if (a.size() > 1) aa.push_back(arg(1)); else aa.push_back(Str(L" "));
            return Method(x, L"join", aa);
        }
        if (n == L"left" || n == L"right") {
            SV x = arg(1);
            if (!AsStr(arg(0), s) || x.k != SV::NUM || x.n < 0) return SV();
            size_t k = std::min(s.size(), (size_t)x.n);
            return Str(n == L"left" ? s.substr(0, k) : s.substr(s.size() - k), arg(0).pieces);
        }
        if (n == L"mid") {
            SV x = arg(1), y = arg(2);
            if (!AsStr(arg(0), s) || x.k != SV::NUM || x.n < 1) return SV();
            size_t st = std::min(s.size(), (size_t)x.n - 1);
            return Str(y.k == SV::NUM ? s.substr(st, (size_t)std::max(0.0, y.n)) : s.substr(st), arg(0).pieces);
        }
        return SV();
    }

    // ---------- statements
    void Assign(const std::vector<std::wstring>& path, bool plus, const SV& v) {
        if (path.size() == 1) {
            const std::wstring k = Key(path[0]);
            if (plus) { auto o = E.vars.find(k); E.vars[k] = o != E.vars.end() ? Concat(o->second, v) : SV(); }
            else E.vars[k] = v;
            return;
        }
        if (Lw(path.back()) == L"showwindow" && v.k == SV::NUM && v.n == 0) E.facts->hidden = true;
    }
    void SkipLineVbs() { while (!End() && Cur().t != T_NL) i++; }
    void Run() {
        while (!End() && E.budget-- > 0) {
            size_t start = i;
            if (E.vbs) Statement_Vbs(); else Statement_Js();
            if (i == start) i++;
        }
    }
    void Statement_Js() {
        if (Is(L";") || Is(L"{") || Is(L"}") || Is(L",")) { i++; return; }
        if (IsId(L"var") || IsId(L"let") || IsId(L"const")) {
            i++;
            while (Cur().t == T_ID) {
                std::wstring name = Cur().s; i++;
                if (Is(L"=")) { i++; SV v = Expr(); E.vars[name] = v; } else E.vars[name] = SV();
                if (Is(L",")) i++; else break;
            }
            return;
        }
        if (IsId(L"function")) { i++; if (Cur().t == T_ID) i++; if (Is(L"(")) SkipParens(); return; }
        if (IsId(L"if") || IsId(L"for") || IsId(L"while") || IsId(L"switch") || IsId(L"catch")) { i++; if (Is(L"(")) SkipParens(); return; }
        if (IsId(L"else") || IsId(L"try") || IsId(L"finally") || IsId(L"do") || IsId(L"break") || IsId(L"continue") || IsId(L"case") || IsId(L"default")) { i++; return; }
        if (IsId(L"return") || IsId(L"throw")) { i++; Expr(); return; }
        if (Cur().t == T_ID) {
            size_t save = i;
            std::vector<std::wstring> path;
            path.push_back(Cur().s); i++;
            while (Is(L".") && t[i + 1].t == T_ID) { path.push_back(t[i + 1].s); i += 2; }
            if (Is(L"=") || Is(L"+=")) {
                bool plus = Is(L"+=");
                i++;
                SV v = Expr();
                Assign(path, plus, v);
                return;
            }
            i = save;
        }
        Expr();
    }
    void SkipParens() {
        int d = 0;
        while (!End()) { if (Is(L"(")) d++; else if (Is(L")")) { d--; if (d == 0) { i++; return; } } i++; }
    }
    void Statement_Vbs() {
        if (Cur().t == T_NL) { i++; return; }
        if (Cur().t != T_ID) { SkipLineVbs(); return; }
        std::wstring w = Lw(Cur().s);
        if (w == L"dim" || w == L"option" || w == L"on" || w == L"end" || w == L"next" || w == L"loop" || w == L"wend" || w == L"exit" ||
            w == L"function" || w == L"sub" || w == L"if" || w == L"else" || w == L"elseif" || w == L"for" || w == L"do" || w == L"while" ||
            w == L"select" || w == L"case" || w == L"private" || w == L"public" || w == L"redim" || w == L"randomize") { SkipLineVbs(); return; }
        if (w == L"execute" || w == L"executeglobal" || w == L"eval") { i++; SV v = Expr(); std::wstring s; if (AsStr(v, s)) Eval(s); SkipLineVbs(); return; }
        if (w == L"set" || w == L"const" || w == L"call") i++;
        if (Cur().t != T_ID) { SkipLineVbs(); return; }
        std::vector<std::wstring> path;
        path.push_back(Cur().s); i++;
        while (Is(L".") && t[i + 1].t == T_ID) { path.push_back(t[i + 1].s); i += 2; }
        if (Is(L"=")) { i++; SV v = Expr(); Assign(path, false, v); SkipLineVbs(); return; }
        // a call: obj.Method args  /  obj.Method(args)
        if (path.size() >= 2) {
            SV base;
            auto it = E.vars.find(Key(path[0]));
            if (it != E.vars.end()) base = it->second;
            else if (Lw(path[0]) == L"wscript") base = Obj(L"global:wscript");
            for (size_t k = 1; k + 1 < path.size(); k++) base = Prop(base, path[k]);
            std::vector<SV> args;
            if (Is(L"(")) args = Args();
            else while (!End() && Cur().t != T_NL) { args.push_back(Expr()); if (Is(L",")) i++; else break; }
            Method(base, path.back(), args);
        }
        SkipLineVbs();
    }
};

bool EndsWith(const std::wstring& s, const wchar_t* e) {
    size_t n = wcslen(e);
    return s.size() >= n && !_wcsicmp(s.c_str() + s.size() - n, e);
}

} // namespace

// Base64 string literals in macro source that decode to readable text (here: a script statement with a {placeholder}).
static void Base64Literals(const Document& doc, Deobf& out) {
    for (size_t idx = 0; idx < doc.Nodes().size(); idx++) {
        const Node& n = doc.Nodes()[idx];
        if (n.kind != NK_VBA || n.text.empty()) continue;
        std::wstring lowAll = Lw(n.text);
        int line = 1;
        for (size_t p = 0; p < n.text.size(); p++) {
            wchar_t c = n.text[p];
            if (c == L'\n') { line++; continue; }
            if (c == L'\'') { while (p < n.text.size() && n.text[p] != L'\n') p++; line++; continue; }
            if (c != L'"') continue;
            std::wstring s;
            size_t q = p + 1;
            while (q < n.text.size() && n.text[q] != L'\n') {
                if (n.text[q] == L'"') { if (q + 1 < n.text.size() && n.text[q + 1] == L'"') { s += L'"'; q += 2; continue; } break; }
                s += n.text[q++];
            }
            p = q;
            if (s.size() < 16 || s.size() > 100000) continue;
            std::string dec; unsigned acc = 0; int bits = 0; bool ok = true;
            for (wchar_t ch : s) {
                int v;
                if (ch >= L'A' && ch <= L'Z') v = ch - L'A'; else if (ch >= L'a' && ch <= L'z') v = ch - L'a' + 26;
                else if (ch >= L'0' && ch <= L'9') v = ch - L'0' + 52; else if (ch == L'+') v = 62; else if (ch == L'/') v = 63;
                else if (ch == L'=') continue; else { ok = false; break; }
                acc = (acc << 6) | v; bits += 6;
                if (bits >= 8) { bits -= 8; dec += (char)(acc >> bits); acc &= (1u << bits) - 1; }
            }
            if (!ok || dec.size() < 8) continue;
            size_t pr = 0, punct = 0;
            for (unsigned char b : dec) { if (b >= 32 && b < 127) pr++; if (strchr(" (){};=./\\\"'", b) && b) punct++; }
            if (pr * 100 < dec.size() * 97 || !punct) continue;
            std::wstring text = Widen(dec, CP_ACP);
            DecodedChain ch;
            ch.module = (int)idx; ch.line = line; ch.proc = L"macro";
            bool script = lowAll.find(L"scriptcontrol") != std::wstring::npos;
            ch.sink = script ? L"MSScriptControl.ExecuteStatement" : L"Base64 string";
            ch.layers.push_back({ L"Base64 string literal decoded", text });
            size_t ph = text.find(L"{pe}");
            if (ph != std::wstring::npos && !doc.VarDrops().empty()) {
                const auto& d = doc.VarDrops()[0];
                std::wstring path = (lowAll.find(L"%appdata%") != std::wstring::npos ? L"%APPDATA%\\" : L"") + d.fileName;
                std::wstring esc; for (wchar_t w : path) { esc += w; if (w == L'\\') esc += L'\\'; }
                std::wstring sub = text;
                for (size_t z = sub.find(L"{pe}"); z != std::wstring::npos; z = sub.find(L"{pe}", z + esc.size())) sub.replace(z, 4, esc);
                ch.layers.push_back({ L"{pe} replaced by the file the macro writes (" + path + L")", sub });
            }
            PeelChain(ch);
            out.chains.push_back(ch);
        }
    }
}

void ScriptEmulate(const Document& doc, Deobf& out) {
    Base64Literals(doc, out);
    // Equation Editor exploits whose font name is a command line (run through WinExec)
    for (auto& xp : doc.Exploits()) {
        const ExploitInfo& X = *xp;
        if (X.eq.command.empty() || X.asmNode < 0) continue;
        DecodedChain ch;
        ch.module = X.asmNode; ch.line = 1; ch.proc = L"Equation Editor"; ch.sink = L"WinExec";
        ch.layers.push_back({ L"Command in the Equation Editor font name (" + X.eq.cve + L")", X.eq.command });
        PeelChain(ch);
        out.chains.push_back(ch);
    }
    for (size_t idx = 0; idx < doc.Nodes().size(); idx++) {
        const Node& n = doc.Nodes()[idx];
        if (n.kind != NK_PAYLOAD || !n.hasData || n.data.empty() || n.data.size() > 8u * 1024 * 1024) continue;
        bool js = EndsWith(n.name, L".js") || EndsWith(n.name, L".sct") || EndsWith(n.name, L".wsf") || EndsWith(n.name, L".hta");
        bool vbs = EndsWith(n.name, L".vbs");
        if (!js && !vbs) continue;
        std::wstring text = DecodeText(n.data);
        std::wstring lt = Lw(text.substr(0, 4096));
        if (!vbs && (lt.find(L"vbscript") != std::wstring::npos)) vbs = true;
        ScriptFacts f;
        f.node = (int)idx;
        f.language = vbs ? L"VBScript" : L"JScript";
        std::wstring all = Lw(text);
        f.signature = all.find(L"begin signature block") != std::wstring::npos;
        Env env;
        env.doc = &doc; env.node = (int)idx; env.file = n.name; env.vbs = vbs; env.out = &out; env.facts = &f;
        Interp it(env, Lex(text, vbs, 1));
        it.Run();
        if (f.hidden || f.signature || f.eval || f.pieceNames || f.wmi || !f.objects.empty()) out.scripts.push_back(f);
    }
}
