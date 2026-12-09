// render.cpp - hex / text / XML / VBA / strings views with syntax coloring
#include <windows.h>
#include "render.h"
#include "explain.h"
#include "deobf.h"
#include <algorithm>
#include <cwctype>
#include <cstdio>

static void Push(Line& l, size_t s, size_t n, Color c) {
    if (!n) return;
    if (!l.spans.empty() && l.spans.back().color == c && l.spans.back().start + l.spans.back().len == s) { l.spans.back().len += (uint32_t)n; return; }
    l.spans.push_back({ (uint32_t)s, (uint32_t)n, c });
}

// ------------------------------------------------------------------ hex
class HexSource : public LineSource {
    const Bytes& d;
public:
    explicit HexSource(const Bytes& b) : d(b) {}
    size_t Count() const override { return d.empty() ? 1 : (d.size() + 15) / 16; }
    size_t MaxWidth() const override { return 78; }
    void Get(size_t i, Line& l) const override {
        l.text.clear(); l.spans.clear();
        if (d.empty()) { l.text = L"(empty)"; Push(l, 0, 7, C_DIM); return; }
        wchar_t b[16];
        swprintf(b, 16, L"%08IX  ", i * 16);
        l.text = b; Push(l, 0, 8, C_OFFSET);
        size_t o = i * 16, n = d.size() - o < 16 ? d.size() - o : 16;
        static const wchar_t* hx = L"0123456789ABCDEF";
        for (size_t k = 0; k < 16; k++) {
            if (k == 8) l.text += L' ';
            size_t s = l.text.size();
            if (k < n) {
                uint8_t c = d[o + k];
                l.text += hx[c >> 4]; l.text += hx[c & 15];
                Push(l, s, 2, c == 0 ? C_HEXZERO : (c >= 32 && c < 127) ? C_HEX : C_HEXHIGH);
            } else l.text += L"  ";
            l.text += L' ';
        }
        l.text += L" |";
        size_t s = l.text.size();
        for (size_t k = 0; k < n; k++) {
            uint8_t c = d[o + k];
            l.text += (c >= 32 && c < 127) ? (wchar_t)c : L'.';
        }
        Push(l, s, n, C_ASCII);
        l.text += L'|';
    }
};

// ------------------------------------------------------------------ text decoding
std::wstring DecodeText(const Bytes& d) {
    if (d.empty()) return L"";
    if (d.size() >= 2 && d[0] == 0xFF && d[1] == 0xFE)
        return std::wstring((const wchar_t*)(d.data() + 2), (d.size() - 2) / 2);
    size_t zeros = 0, lim = d.size() < 2048 ? d.size() : 2048;
    for (size_t i = 1; i < lim; i += 2) if (!d[i]) zeros++;
    if (lim > 8 && zeros * 4 > lim) return std::wstring((const wchar_t*)d.data(), d.size() / 2);   // UTF-16LE w/o BOM
    size_t skip = (d.size() >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) ? 3 : 0;
    const char* p = (const char*)d.data() + skip;
    int len = (int)(d.size() - skip);
    UINT cp = CP_UTF8;
    int n = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, p, len, nullptr, 0);
    if (n <= 0) { cp = CP_ACP; n = MultiByteToWideChar(cp, 0, p, len, nullptr, 0); }
    std::wstring w(n, 0);
    if (n) MultiByteToWideChar(cp, 0, p, len, &w[0], n);
    return w;
}

static std::vector<std::wstring> SplitLines(const std::wstring& t) {
    std::vector<std::wstring> v;
    std::wstring cur;
    for (size_t i = 0; i < t.size(); i++) {
        wchar_t c = t[i];
        if (c == L'\r') { if (i + 1 < t.size() && t[i + 1] == L'\n') i++; v.push_back(cur); cur.clear(); }
        else if (c == L'\n') { v.push_back(cur); cur.clear(); }
        else if (c == L'\t') cur.append(4 - cur.size() % 4, L' ');
        else if (c < 32 || c == 0x7F) cur += L'\x00B7';
        else cur += c;
    }
    v.push_back(cur);
    return v;
}

// ------------------------------------------------------------------ XML pretty printer
static std::wstring PrettyXml(const std::wstring& s) {
    std::vector<std::wstring> tok;
    for (size_t i = 0; i < s.size();) {
        if (s[i] == L'<') {
            size_t e;
            if (!s.compare(i, 4, L"<!--")) { e = s.find(L"-->", i); e = e == std::wstring::npos ? s.size() : e + 3; }
            else if (!s.compare(i, 9, L"<![CDATA[")) { e = s.find(L"]]>", i); e = e == std::wstring::npos ? s.size() : e + 3; }
            else {
                e = i + 1; wchar_t q = 0;
                for (; e < s.size(); e++) { if (q) { if (s[e] == q) q = 0; } else if (s[e] == L'"' || s[e] == L'\'') q = s[e]; else if (s[e] == L'>') break; }
                e = e < s.size() ? e + 1 : s.size();
            }
            tok.push_back(s.substr(i, e - i)); i = e;
        } else {
            size_t e = s.find(L'<', i); if (e == std::wstring::npos) e = s.size();
            std::wstring t = s.substr(i, e - i);
            size_t a = t.find_first_not_of(L" \r\n\t");
            if (a != std::wstring::npos) tok.push_back(t.substr(a, t.find_last_not_of(L" \r\n\t") - a + 1));
            i = e;
        }
    }
    auto isOpen = [](const std::wstring& t) { return t.size() > 1 && t[0] == L'<' && t[1] != L'/' && t[1] != L'?' && t[1] != L'!' && t[t.size() - 2] != L'/'; };
    auto isClose = [](const std::wstring& t) { return t.size() > 1 && t[0] == L'<' && t[1] == L'/'; };
    std::wstring out;
    int ind = 0;
    for (size_t i = 0; i < tok.size(); i++) {
        if (isClose(tok[i]) && ind > 0) ind--;
        out.append(ind * 2, L' ');
        out += tok[i];
        if (isOpen(tok[i])) {
            if (i + 2 < tok.size() && tok[i + 1][0] != L'<' && isClose(tok[i + 2])) { out += tok[i + 1] + tok[i + 2]; i += 2; }
            else if (i + 1 < tok.size() && isClose(tok[i + 1])) { out += tok[i + 1]; i++; }
            else ind++;
        }
        out += L'\n';
    }
    return out;
}

// ------------------------------------------------------------------ lexers
static const wchar_t* kVbaKw[] = {
    L"and",L"as",L"attribute",L"boolean",L"byref",L"byte",L"byval",L"call",L"case",L"const",L"currency",L"date",L"declare",
    L"dim",L"do",L"double",L"each",L"else",L"elseif",L"end",L"enum",L"erase",L"error",L"event",L"exit",L"explicit",L"false",
    L"for",L"friend",L"function",L"get",L"global",L"gosub",L"goto",L"if",L"implements",L"in",L"integer",L"is",L"let",L"lib",
    L"like",L"long",L"longlong",L"longptr",L"loop",L"me",L"mod",L"new",L"next",L"not",L"nothing",L"object",L"on",L"option",
    L"optional",L"or",L"paramarray",L"preserve",L"private",L"property",L"ptrsafe",L"public",L"raiseevent",L"redim",L"resume",
    L"return",L"select",L"set",L"single",L"static",L"step",L"stop",L"string",L"sub",L"then",L"to",L"true",L"type",L"until",
    L"variant",L"wend",L"while",L"with",L"withevents",L"xor",L"private",L"base",L"compare",L"binary",L"text",L"module",nullptr };
// Calls frequently abused by malicious macros: shown in the alert color.
static const wchar_t* kVbaAlert[] = {
    L"autoopen",L"auto_open",L"autoexec",L"autoclose",L"auto_close",L"document_open",L"document_close",L"workbook_open",
    L"workbook_activate",L"shell",L"createobject",L"getobject",L"wscript",L"shellexecute",L"urldownloadtofile",L"xmlhttp",
    L"adodb",L"callbyname",L"environ",L"kill",L"chr",L"chrw",L"strreverse",L"execute",L"run",L"virtualalloc",L"rtlmovememory",
    L"createthread",L"powershell",L"cmd",L"savetofile",L"responsebody",L"open",L"write",L"put",L"binary",L"declare",L"lib",nullptr };

static bool InList(const wchar_t** list, const std::wstring& w) {
    for (int i = 0; list[i]; i++) if (!_wcsicmp(list[i], w.c_str())) return true;
    return false;
}

static void LexVba(Line& l) {
    const std::wstring& t = l.text;
    size_t i = 0, n = t.size();
    while (i < n) {
        wchar_t c = t[i];
        if (c == L'\'') { Push(l, i, n - i, C_COMMENT); return; }
        if (c == L'"') {
            size_t s = i++;
            while (i < n) { if (t[i] == L'"') { if (i + 1 < n && t[i + 1] == L'"') i += 2; else { i++; break; } } else i++; }
            Push(l, s, i - s, C_STRING); continue;
        }
        if (iswdigit(c) || (c == L'&' && i + 1 < n && (t[i + 1] == L'H' || t[i + 1] == L'h' || t[i + 1] == L'O' || t[i + 1] == L'o'))) {
            size_t s = i; i += (c == L'&') ? 2 : 1;
            while (i < n && (iswxdigit(t[i]) || t[i] == L'.' || t[i] == L'&' || t[i] == L'#')) i++;
            Push(l, s, i - s, C_NUMBER); continue;
        }
        if (iswalpha(c) || c == L'_') {
            size_t s = i;
            while (i < n && (iswalnum(t[i]) || t[i] == L'_')) i++;
            std::wstring w = t.substr(s, i - s);
            if (!_wcsicmp(w.c_str(), L"rem") && (i == n || t[i] == L' ')) { Push(l, s, n - s, C_COMMENT); return; }
            Push(l, s, i - s, InList(kVbaAlert, w) ? C_ALERT : InList(kVbaKw, w) ? C_KEYWORD : C_TEXT);
            continue;
        }
        Push(l, i, 1, wcschr(L"()=+-*/\\&<>,.:^", c) ? C_PUNCT : C_TEXT);
        i++;
    }
}

enum XState : uint8_t { XS_TEXT, XS_TAG, XS_COMMENT, XS_CDATA };

static XState LexXml(Line& l, XState st) {
    const std::wstring& t = l.text;
    size_t i = 0, n = t.size();
    while (i < n) {
        if (st == XS_COMMENT || st == XS_CDATA) {
            const wchar_t* end = st == XS_COMMENT ? L"-->" : L"]]>";
            size_t e = t.find(end, i);
            size_t stop = e == std::wstring::npos ? n : e + 3;
            Push(l, i, stop - i, st == XS_COMMENT ? C_COMMENT : C_STRING);
            i = stop;
            if (e != std::wstring::npos) st = XS_TEXT;
            continue;
        }
        if (st == XS_TEXT) {
            if (!t.compare(i, 4, L"<!--")) { st = XS_COMMENT; continue; }
            if (!t.compare(i, 9, L"<![CDATA[")) { Push(l, i, 9, C_PUNCT); i += 9; st = XS_CDATA; continue; }
            if (t[i] == L'<') {
                size_t s = i++;
                if (i < n && (t[i] == L'/' || t[i] == L'?' || t[i] == L'!')) i++;
                Push(l, s, i - s, C_PUNCT);
                s = i;
                while (i < n && !iswspace(t[i]) && t[i] != L'>' && t[i] != L'/') i++;
                Push(l, s, i - s, C_TAG);
                st = XS_TAG; continue;
            }
            size_t s = i;
            if (t[i] == L'&') { while (i < n && t[i] != L';' && !iswspace(t[i])) i++; if (i < n && t[i] == L';') i++; Push(l, s, i - s, C_NUMBER); continue; }
            while (i < n && t[i] != L'<' && t[i] != L'&') i++;
            Push(l, s, i - s, C_TEXT); continue;
        }
        // inside a tag
        wchar_t c = t[i];
        if (c == L'"' || c == L'\'') {
            size_t s = i++;
            while (i < n && t[i] != c) i++;
            if (i < n) i++;
            Push(l, s, i - s, C_STRING); continue;
        }
        if (c == L'>' || c == L'/' || c == L'?' || c == L'=') { Push(l, i, 1, C_PUNCT); if (c == L'>') st = XS_TEXT; i++; continue; }
        if (iswspace(c)) { Push(l, i, 1, C_TEXT); i++; continue; }
        size_t s = i;
        while (i < n && !iswspace(t[i]) && !wcschr(L"=>/\"'", t[i])) i++;
        Push(l, s, i - s, C_ATTR);
    }
    return st;
}

// ------------------------------------------------------------------ text source
class TextSource : public LineSource {
    std::vector<std::wstring> m_lines;
    std::vector<uint8_t> m_state;      // lexer state at line start (XML)
    std::vector<std::wstring> m_notes; // VBA explanations (optional)
    std::vector<uint8_t> m_junk;       // VBA: line marked as junk by the de-obfuscator
    std::vector<size_t> m_map;         // visible line -> source line (when junk lines are hidden)
    size_t m_noteCol = 0;
    ViewHint m_mode;
    size_t m_width = 0;
    size_t Src(size_t i) const { return m_map.empty() ? i : m_map[i]; }
public:
    TextSource(const std::wstring& text, ViewHint mode, const VbaView* v = nullptr) : m_mode(mode) {
        if (mode == VH_XML) {
            size_t nl = 0;
            for (wchar_t c : text) if (c == L'\n') nl++;
            m_lines = SplitLines(nl < text.size() / 400 + 2 ? PrettyXml(text) : text);
            if (!m_lines.empty() && m_lines.back().empty() && m_lines.size() > 1) m_lines.pop_back();
            XState st = XS_TEXT;
            Line tmp;
            for (auto& s : m_lines) { m_state.push_back(st); tmp.text = s; tmp.spans.clear(); st = LexXml(tmp, st); }
        } else m_lines = SplitLines(text);
        if (v && mode == VH_VBA) {
            if (v->rename && !v->rename->empty()) for (auto& s : m_lines) s = RenameLine(s, *v->rename);
            if (v->notes) {
                m_junk.assign(m_lines.size(), 0);
                for (auto& n : *v->notes) if (n.second.junk && n.first < m_lines.size()) m_junk[n.first] = 1;
                if (v->hideJunk) {
                    for (size_t i = 0; i < m_lines.size(); i++) if (!m_junk[i]) m_map.push_back(i);
                    if (m_map.empty()) m_map.push_back(0);
                }
            }
        }
        for (size_t i = 0; i < Count(); i++) if (m_lines[Src(i)].size() > m_width) m_width = m_lines[Src(i)].size();
        if (v && v->explain && mode == VH_VBA) {
            if (v->notesOnly) {
                m_notes.assign(m_lines.size(), L"");
                if (v->notes) for (auto& n : *v->notes) if (n.first < m_lines.size()) m_notes[n.first] = n.second.text;
            } else m_notes = ExplainVbaLines(m_lines, v->notes);
            if (v->rename && !v->rename->empty()) for (auto& n : m_notes) n = RenameWords(n, *v->rename);
            m_noteCol = m_width + 2 < 64 ? m_width + 2 : 64;      // align notes in a column where possible
            for (size_t k = 0; k < Count(); k++) {
                size_t i = Src(k);
                if (m_notes[i].empty()) continue;
                size_t w = (m_lines[i].size() + 2 > m_noteCol ? m_lines[i].size() + 2 : m_noteCol) + wcslen(EXPLAIN_PREFIX) + m_notes[i].size();
                if (w > m_width) m_width = w;
            }
        }
    }
    size_t Count() const override { return m_map.empty() ? m_lines.size() : m_map.size(); }
    size_t MaxWidth() const override { return m_width; }
    size_t LineNo(size_t i) const override { return Src(i) + 1; }
    size_t IndexOf(size_t lineNo) const override {
        if (m_map.empty()) return lineNo ? lineNo - 1 : 0;
        size_t k = std::lower_bound(m_map.begin(), m_map.end(), lineNo ? lineNo - 1 : 0) - m_map.begin();
        return k < m_map.size() ? k : m_map.size() - 1;
    }
    std::wstring Note(size_t i) const override { size_t s = Src(i); return s < m_notes.size() ? m_notes[s] : L""; }
    void Get(size_t vi, Line& l) const override {
        size_t i = Src(vi);
        l.text = m_lines[i]; l.spans.clear();
        if (m_mode == VH_VBA) {
            if (i < m_junk.size() && m_junk[i]) Push(l, 0, l.text.size(), C_DIM);      // junk: greyed out
            else LexVba(l);
            if (i < m_notes.size() && !m_notes[i].empty()) {
                size_t col = l.text.size() + 2 > m_noteCol ? l.text.size() + 2 : m_noteCol;
                l.text.append(col - l.text.size(), L' ');
                size_t s = l.text.size();
                l.text += EXPLAIN_PREFIX + m_notes[i];
                Push(l, s, l.text.size() - s, i < m_junk.size() && m_junk[i] ? C_DIM : C_NOTE);
            }
        }
        else if (m_mode == VH_XML) LexXml(l, (XState)m_state[i]);
        else if (m_mode == VH_STRINGS) {
            size_t sp = l.text.find(L"  ");
            if (sp != std::wstring::npos && sp + 5 <= l.text.size()) { Push(l, 0, sp, C_OFFSET); Push(l, sp + 2, 1, C_DIM); Push(l, sp + 5, l.text.size() - sp - 5, C_TEXT); }
        } else Push(l, 0, l.text.size(), C_TEXT);
    }
};

// Decoded commands: "==" headings, "--" layer titles, "'" remarks, URLs in alert color.
class DecodedSource : public LineSource {
    std::vector<std::wstring> m_lines;
    size_t m_width = 0;
public:
    explicit DecodedSource(const std::wstring& t) : m_lines(SplitLines(t)) { for (auto& s : m_lines) if (s.size() > m_width) m_width = s.size(); }
    size_t Count() const override { return m_lines.size(); }
    size_t MaxWidth() const override { return m_width; }
    void Get(size_t i, Line& l) const override {
        l.text = m_lines[i]; l.spans.clear();
        const std::wstring& s = l.text;
        if (!s.compare(0, 2, L"==")) { Push(l, 0, s.size(), C_KEYWORD); return; }
        if (!s.compare(0, 2, L"--")) { Push(l, 0, s.size(), C_TAG); return; }
        if (!s.compare(0, 1, L"'")) { Push(l, 0, s.size(), C_COMMENT); return; }
        std::wstring lo = s;
        for (auto& c : lo) c = (wchar_t)towlower(c);
        size_t p = 0;
        for (;;) {
            size_t a = lo.find(L"http", p);
            if (a == std::wstring::npos || lo.compare(a, 7, L"http://") && lo.compare(a, 8, L"https://")) {
                if (a == std::wstring::npos) break;
                p = a + 4; continue;
            }
            size_t e = a;
            while (e < s.size() && s[e] > 32 && !wcschr(L"'\"@,;()<>", s[e])) e++;
            if (a > p) Push(l, p, a - p, C_TEXT);
            Push(l, a, e - a, C_ALERT);
            p = e;
        }
        if (p < s.size()) Push(l, p, s.size() - p, C_TEXT);
    }
};

static std::wstring ExtractStrings(const Bytes& d) {
    std::wstring out;
    wchar_t b[24];
    const size_t minLen = 4;
    // ASCII
    for (size_t i = 0; i < d.size();) {
        size_t s = i;
        while (i < d.size() && d[i] >= 32 && d[i] < 127) i++;
        if (i - s >= minLen) { swprintf(b, 24, L"%08IX  A  ", s); out += b; out.append(d.begin() + s, d.begin() + i); out += L'\n'; }
        if (i == s) i++;
    }
    // UTF-16LE
    for (size_t i = 0; i + 1 < d.size();) {
        size_t s = i;
        while (i + 1 < d.size() && d[i + 1] == 0 && d[i] >= 32 && d[i] < 127) i += 2;
        if ((i - s) / 2 >= minLen) {
            swprintf(b, 24, L"%08IX  U  ", s); out += b;
            for (size_t k = s; k < i; k += 2) out += (wchar_t)d[k];
            out += L'\n';
        }
        if (i == s) i++;
    }
    if (out.empty()) out = L"(no strings of 4+ characters)";
    return out;
}

LineSource* CreateSource(const Node& n, ViewHint mode, bool explain) {
    if (mode == VH_AUTO) mode = Document::Detect(n);
    if (mode == VH_HEX) return new HexSource(n.data);
    if (mode == VH_STRINGS) return new TextSource(ExtractStrings(n.data), VH_STRINGS);
    VbaView v; v.explain = explain;
    return CreateSource(n, mode, v);
}

LineSource* CreateSource(const Node& n, ViewHint mode, const VbaView& v) {
    if (mode == VH_AUTO) mode = Document::Detect(n);
    if (mode == VH_HEX) return new HexSource(n.data);
    if (mode == VH_STRINGS) return new TextSource(ExtractStrings(n.data), VH_STRINGS);
    if (mode == VH_VBA && n.kind == NK_XLM) {
        VbaView x = v; x.notesOnly = true; x.rename = nullptr;
        return new TextSource(n.text, VH_VBA, &x);
    }
    if (mode == VH_VBA) return new TextSource(n.kind == NK_VBA ? n.text : DecodeText(n.data), VH_VBA, &v);
    return new TextSource(DecodeText(n.data), mode);
}

LineSource* CreateDecodedSource(const std::wstring& text) { return new DecodedSource(text); }
