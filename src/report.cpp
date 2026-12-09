// report.cpp - report writers. PDF and DOCX are produced directly (no libraries):
//   PDF : PDF 1.4, standard Type1 fonts (Helvetica/Courier, WinAnsi), vector flow diagrams
//   DOCX: stored ZIP with WordprocessingML, tables, code paragraphs and PNG diagrams
#include <windows.h>
#include "report.h"
#include "graphview.h"
#include "cli.h"
#include "zip.h"
#include "shellcode.h"
#include <cstdio>
#include <cstdarg>

// ------------------------------------------------------------------ helpers
static std::string U8(const std::wstring& s) {
    if (s.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string o(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), &o[0], n, nullptr, nullptr);
    return o;
}

static std::wstring Now() {
    SYSTEMTIME t; GetLocalTime(&t);
    wchar_t b[40];
    swprintf(b, 40, L"%04u-%02u-%02u %02u:%02u:%02u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    return b;
}

static std::wstring Num(uint64_t v) {                // 1234567 -> 1,234,567
    std::wstring s = std::to_wstring(v), o;
    for (size_t i = 0; i < s.size(); i++) { if (i && (s.size() - i) % 3 == 0) o += L','; o += s[i]; }
    return o;
}

static std::wstring RelPath(const Node& n) {
    size_t s = n.path.find(L'/');
    return s == std::wstring::npos ? n.path : n.path.substr(s + 1);
}

static std::wstring NodeSha(const Analysis& a, int id) {
    for (auto& h : a.hashes) if (h.node == id) return h.sha256;
    return L"";
}

static int Depth(const Document& d, int id) { int k = 0; for (int p = d.Get(id).parent; p > 0; p = d.Get(p).parent) k++; return k; }

static std::vector<int> TreeOrder(const Document& d) {
    std::vector<int> order, st(d.Get(0).children.rbegin(), d.Get(0).children.rend());
    while (!st.empty()) { int i = st.back(); st.pop_back(); order.push_back(i); st.insert(st.end(), d.Get(i).children.rbegin(), d.Get(i).children.rend()); }
    return order;
}

// Long decoded layers are shortened in PDF/DOCX (the text and JSON reports keep everything).
static std::wstring Clip(const std::wstring& s, size_t max) {
    if (s.size() <= max) return s;
    return s.substr(0, max) + L" ... (" + std::to_wstring(s.size() - max) + L" more characters; see the text or JSON report)";
}
static std::wstring ChainTitle(const Document& d, const DecodedChain& c, size_t k) {
    std::wstring s = L"Command " + std::to_wstring(k) + L": " + c.sink + L" in " + c.proc + L" (" + d.Get(c.module).name + L" line " + std::to_wstring(c.line) + L")";
    if (c.pieces > 1) s += L", built from " + std::to_wstring(c.pieces) + L" pieces";
    return s;
}

static std::vector<std::wstring> SourceLines(const std::wstring& t) {
    std::vector<std::wstring> v; std::wstring cur;
    for (size_t i = 0; i < t.size(); i++) {
        wchar_t c = t[i];
        if (c == L'\r') { if (i + 1 < t.size() && t[i + 1] == L'\n') i++; v.push_back(cur); cur.clear(); }
        else if (c == L'\n') { v.push_back(cur); cur.clear(); }
        else if (c == L'\t') cur += L"    ";
        else cur += (c < 32) ? L' ' : c;
    }
    if (!cur.empty()) v.push_back(cur);
    return v;
}

static bool WriteFileBytes(const std::wstring& path, const std::string& s, std::wstring& err) {
    Bytes b(s.begin(), s.end());
    if (!WriteBytes(path, b)) { err = L"Cannot write " + path; return false; }
    return true;
}

ReportFormat ReportFormatFromPath(const std::wstring& p) {
    size_t d = p.find_last_of(L'.');
    std::wstring e = d == std::wstring::npos ? L"" : p.substr(d + 1);
    if (!_wcsicmp(e.c_str(), L"pdf")) return RF_PDF;
    if (!_wcsicmp(e.c_str(), L"docx")) return RF_DOCX;
    if (!_wcsicmp(e.c_str(), L"json")) return RF_JSON;
    return RF_TEXT;
}

std::wstring GraphToText(const Graph& g) {
    if (g.nodes.empty()) return L"  (empty)\n";
    // Same-named nodes (e.g. two AutoOpen procedures) get their location appended.
    auto label = [&](int i) {
        for (size_t k = 0; k < g.nodes.size(); k++)
            if ((int)k != i && g.nodes[k].title == g.nodes[i].title) return g.nodes[i].title + L" (" + g.nodes[i].sub + L")";
        return g.nodes[i].title;
    };
    std::wstring s;
    std::vector<char> linked(g.nodes.size(), 0);
    for (auto& e : g.edges) {
        linked[e.a] = linked[e.b] = 1;
        std::wstring b = label(e.b);
        s += L"  " + label(e.a) + (e.back ? L"  <-loop-  " : L"  -->  ") + b +
             (g.nodes[e.b].sub.empty() || b != g.nodes[e.b].title ? L"" : L"   [" + g.nodes[e.b].sub + L"]") + L"\n";
    }
    for (size_t i = 0; i < g.nodes.size(); i++)
        if (!linked[i]) s += L"  " + g.nodes[i].title + L"   [" + g.nodes[i].sub + L"]\n";
    return s;
}

// ------------------------------------------------------------------ TEXT
static std::wstring BuildText(const Document& d, const Analysis& a, const ReportOptions& o) {
    std::wstring s;
    auto H = [&](const std::wstring& t) { s += L"\n" + t + L"\n" + std::wstring(t.size(), L'=') + L"\n"; };
    s += L"OleViewer analysis report\n=========================\n";
    s += L"Generated : " + Now() + L"  (OleViewer " OLEVIEW_VERSION L")\n";
    s += L"File      : " + a.fileName + L"\nPath      : " + a.filePath + L"\n";
    s += L"Size      : " + Num(a.fileSize) + L" bytes\nFormat    : " + a.format + L"\n";
    s += L"MD5       : " + a.md5 + L"\nSHA-1     : " + a.sha1 + L"\nSHA-256   : " + a.sha256 + L"\n";
    s += L"\nVerdict   : " + a.verdict + L"  (risk score " + std::to_wstring(a.score) + L"/100)\n";
    wchar_t b[256];
    swprintf(b, 256, L"Contents  : %d storages, %d streams, %d parts, %d macro module(s), %d embedded object(s)\n",
             a.storages, a.streams, a.parts, a.macros, a.objects);
    s += b;

    H(L"Findings (" + std::to_wstring(a.findings.size()) + L")");
    if (a.findings.empty()) s += L"  none\n";
    for (auto& f : a.findings) {
        swprintf(b, 256, L"  [%-6s] ", SeverityName(f.sev));
        s += b + f.category + L": " + f.title + L"\n";
        if (!f.detail.empty()) s += L"            " + f.detail + L"\n";
        if (!f.location.empty()) s += L"            at " + f.location + L"\n";
    }
    H(L"Indicators of compromise (" + std::to_wstring(a.iocs.size()) + L")");
    if (a.iocs.empty()) s += L"  none\n";
    for (auto& i : a.iocs) { swprintf(b, 256, L"  %-5s ", i.type.c_str()); s += b + i.value + L"    (" + i.location + L")\n"; }
    if (!a.deobf.chains.empty() || !a.deobf.strings.empty()) {
        H(a.deobf.chains.empty() ? L"Decoded strings" : L"Decoded commands (" + std::to_wstring(a.deobf.chains.size()) + L")");
        s += DecodedText(a.deobf, d);
    }

    H(L"Structure");
    for (int id : TreeOrder(d)) {
        const Node& n = d.Get(id);
        std::wstring line = std::wstring(2 + 2 * Depth(d, id), L' ') + n.name;
        if (line.size() < 56) line.append(56 - line.size(), L' ');
        swprintf(b, 256, L" %-8s %12s  ", Document::KindName(n.kind).c_str(), n.hasData ? Num(n.data.size()).c_str() : L"-");
        s += line + b + NodeSha(a, id) + L"\n";
    }
    H(L"OLE flow");
    s += GraphToText(a.oleFlow);
    H(L"Macro flow");
    s += GraphToText(a.macroFlow);

    for (auto& xp : d.Exploits()) {
        H(L"Exploit code: " + RelPath(d.Get(xp->asmNode)));
        for (auto& st : xp->run.steps) s += L"  - " + st + L"\n";
        s += L"  Emulation ended: " + xp->run.stop + L"\n";
        if (o.includeSource) s += L"\n" + d.Get(xp->asmNode).text;
    }
    for (int m : a.xlmSheets) {
        const Node& n = d.Get(m);
        H(L"Excel 4.0 macro sheet: " + RelPath(n));
        s += L"  " + n.info + L"\n";
        if (o.includeSource) { int ln = 1; for (auto& l : SourceLines(n.text)) { swprintf(b, 256, L"%5d | ", ln++); s += b + l + L"\n"; } }
    }
    for (int m : a.modules) {
        const Node& n = d.Get(m);
        H(L"VBA module: " + RelPath(n));
        for (auto& p : a.procs) {
            if (p.module != m) continue;
            s += L"  " + p.kind + L" " + p.name + L"  (line " + std::to_wstring(p.line) + L")" + (p.autoExec ? L"  [auto-exec]" : L"");
            if (!p.calls.empty()) { s += L"  calls:"; for (int c : p.calls) s += L" " + a.procs[c].name; }
            if (!p.apis.empty()) { s += L"  uses:"; for (auto& x : p.apis) s += L" " + x; }
            s += L"\n";
        }
        if (o.includeSource) {
            s += L"\n";
            int ln = 1;
            for (auto& l : SourceLines(n.text)) { swprintf(b, 256, L"%5d | ", ln++); s += b + l + L"\n"; }
        }
    }
    return s;
}

// ------------------------------------------------------------------ JSON
static std::string J(const std::wstring& s) {
    std::string u = U8(s), o = "\"";
    for (unsigned char c : u) {
        switch (c) {
        case '"': o += "\\\""; break; case '\\': o += "\\\\"; break;
        case '\n': o += "\\n"; break; case '\r': o += "\\r"; break; case '\t': o += "\\t"; break;
        default:
            if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); o += b; }
            else o += (char)c;
        }
    }
    return o + "\"";
}

static std::string JGraph(const Graph& g) {
    static const char* st[] = { "document", "container", "vba_project", "vba_module", "payload", "object", "external",
                                 "trigger", "procedure", "auto_exec_procedure", "api_high", "api_medium" };
    std::string s = "{\"nodes\":[";
    for (size_t i = 0; i < g.nodes.size(); i++) {
        if (i) s += ",";
        s += "{\"id\":" + std::to_string(i) + ",\"label\":" + J(g.nodes[i].title) + ",\"detail\":" + J(g.nodes[i].sub) +
             ",\"type\":\"" + st[g.nodes[i].style] + "\"}";
    }
    s += "],\"edges\":[";
    for (size_t i = 0; i < g.edges.size(); i++) {
        if (i) s += ",";
        s += "{\"from\":" + std::to_string(g.edges[i].a) + ",\"to\":" + std::to_string(g.edges[i].b) + (g.edges[i].back ? ",\"loop\":true" : "") + "}";
    }
    return s + "]}";
}

static std::string BuildJson(const Document& d, const Analysis& a, const ReportOptions& o) {
    std::string s = "{\n  \"generator\": " + J(L"OleViewer " OLEVIEW_VERSION) + ",\n  \"generated\": " + J(Now()) + ",\n";
    s += "  \"file\": {\"name\": " + J(a.fileName) + ", \"path\": " + J(a.filePath) + ", \"size\": " + std::to_string(a.fileSize) +
         ", \"format\": " + J(a.format) + ", \"md5\": " + J(a.md5) + ", \"sha1\": " + J(a.sha1) + ", \"sha256\": " + J(a.sha256) + "},\n";
    s += "  \"summary\": {\"verdict\": " + J(a.verdict) + ", \"score\": " + std::to_string(a.score) +
         ", \"storages\": " + std::to_string(a.storages) + ", \"streams\": " + std::to_string(a.streams) +
         ", \"parts\": " + std::to_string(a.parts) + ", \"macro_modules\": " + std::to_string(a.macros) +
         ", \"embedded_objects\": " + std::to_string(a.objects) + "},\n";
    s += "  \"findings\": [";
    for (size_t i = 0; i < a.findings.size(); i++) {
        const Finding& f = a.findings[i];
        s += std::string(i ? "," : "") + "\n    {\"severity\": " + J(SeverityName(f.sev)) + ", \"category\": " + J(f.category) +
             ", \"title\": " + J(f.title) + ", \"detail\": " + J(f.detail) + ", \"location\": " + J(f.location) + "}";
    }
    s += "\n  ],\n  \"iocs\": [";
    for (size_t i = 0; i < a.iocs.size(); i++)
        s += std::string(i ? "," : "") + "\n    {\"type\": " + J(a.iocs[i].type) + ", \"value\": " + J(a.iocs[i].value) + ", \"location\": " + J(a.iocs[i].location) + "}";
    s += "\n  ],\n  \"decoded\": [";
    for (size_t i = 0; i < a.deobf.chains.size(); i++) {
        const DecodedChain& c = a.deobf.chains[i];
        s += std::string(i ? "," : "") + "\n    {\"sink\": " + J(c.sink) + ", \"module\": " + J(d.Get(c.module).name) + ", \"line\": " + std::to_string(c.line) +
             ", \"procedure\": " + J(c.proc) + ", \"pieces\": " + std::to_string(c.pieces) + ", \"layers\": [";
        for (size_t k = 0; k < c.layers.size(); k++)
            s += std::string(k ? ", " : "") + "{\"title\": " + J(c.layers[k].title) + ", \"text\": " + J(c.layers[k].text) + "}";
        s += "]}";
    }
    s += "\n  ],\n  \"decoded_strings\": [";
    for (size_t i = 0; i < a.deobf.strings.size(); i++) {
        const DecodedString& x = a.deobf.strings[i];
        s += std::string(i ? "," : "") + "\n    {\"module\": " + J(d.Get(x.module).name) + ", \"line\": " + std::to_string(x.line) + ", \"value\": " + J(x.value) + "}";
    }
    s += "\n  ],\n  \"junk_lines\": " + std::to_string(a.deobf.junkLines) + ",\n  \"random_names\": " + std::to_string(a.deobf.randomNames) +
         ",\n  \"names\": " + std::to_string(a.deobf.names);
    s += ",\n  \"nodes\": [";
    bool first = true;
    for (int id : TreeOrder(d)) {
        const Node& n = d.Get(id);
        s += std::string(first ? "" : ",") + "\n    {\"path\": " + J(RelPath(n)) + ", \"kind\": " + J(Document::KindName(n.kind)) +
             ", \"size\": " + (n.hasData ? std::to_string(n.data.size()) : "null") + ", \"sha256\": " + (n.hasData ? J(NodeSha(a, id)) : "null") +
             ", \"info\": " + J(n.info) + "}";
        first = false;
    }
    s += "\n  ],\n  \"exploits\": [";
    for (size_t k = 0; k < d.Exploits().size(); k++) {
        const ExploitInfo& X = *d.Exploits()[k];
        s += std::string(k ? "," : "") + "\n    {\"path\": " + J(RelPath(d.Get(X.asmNode))) + ", \"cve\": " + J(X.eq.cve) +
             ", \"font_name_length\": " + std::to_string(X.eq.nameLen);
        if (X.eq.hasRet) { char r[32]; sprintf_s(r, "\"0x%08X\"", X.eq.ret); s += std::string(", \"return_address\": ") + r; }
        s += ", \"decrypted_bytes\": " + std::to_string(X.run.decrypted) + ", \"jumps\": " + std::to_string(X.run.jumps) + ", \"steps\": [";
        for (size_t i = 0; i < X.run.steps.size(); i++) s += (i ? ", " : "") + J(X.run.steps[i]);
        s += "], \"strings\": [";
        for (size_t i = 0; i < X.run.strings.size(); i++) s += (i ? ", " : "") + J(X.run.strings[i]);
        s += "], \"stop\": " + J(X.run.stop);
        if (o.includeSource) s += ", \"listing\": " + J(d.Get(X.asmNode).text);
        s += "}";
    }
    s += "\n  ],\n  \"excel4_macro_sheets\": [";
    for (size_t k = 0; k < a.xlmSheets.size(); k++) {
        const Node& n = d.Get(a.xlmSheets[k]);
        s += std::string(k ? "," : "") + "\n    {\"sheet\": " + J(n.name) + ", \"path\": " + J(RelPath(n)) + ", \"info\": " + J(n.info);
        if (o.includeSource) s += ", \"source\": " + J(n.text);
        s += "}";
    }
    s += "\n  ],\n  \"macros\": [";
    for (size_t k = 0; k < a.modules.size(); k++) {
        int m = a.modules[k];
        s += std::string(k ? "," : "") + "\n    {\"module\": " + J(d.Get(m).name) + ", \"path\": " + J(RelPath(d.Get(m))) + ", \"procedures\": [";
        bool f1 = true;
        for (auto& p : a.procs) {
            if (p.module != m) continue;
            s += std::string(f1 ? "" : ", ") + "{\"name\": " + J(p.name) + ", \"kind\": " + J(p.kind) + ", \"line\": " + std::to_string(p.line) +
                 ", \"auto_exec\": " + (p.autoExec ? "true" : "false") + ", \"calls\": [";
            for (size_t c = 0; c < p.calls.size(); c++) s += (c ? "," : "") + J(a.procs[p.calls[c]].name);
            s += "], \"uses\": [";
            for (size_t c = 0; c < p.apis.size(); c++) s += (c ? "," : "") + J(p.apis[c]);
            s += "]}";
            f1 = false;
        }
        s += "]";
        if (o.includeSource) s += ", \"source\": " + J(d.Get(m).text);
        s += "}";
    }
    s += "\n  ],\n  \"flow\": {\"ole\": " + JGraph(a.oleFlow) + ",\n           \"macro\": " + JGraph(a.macroFlow) + "}\n}\n";
    return s;
}

// ------------------------------------------------------------------ ZIP (stored) for DOCX
namespace {
struct ZipOut {
    std::string out, cd;
    int count = 0;
    static void P16(std::string& s, uint16_t v) { s += (char)v; s += (char)(v >> 8); }
    static void P32(std::string& s, uint32_t v) { P16(s, (uint16_t)v); P16(s, (uint16_t)(v >> 16)); }
    void Add(const std::string& name, const std::string& data) {
        uint32_t crc = Crc32((const uint8_t*)data.data(), data.size()), off = (uint32_t)out.size();
        const uint16_t time = 0, date = (uint16_t)((46 << 9) | (1 << 5) | 1);    // 2026-01-01
        P32(out, 0x04034b50); P16(out, 20); P16(out, 0); P16(out, 0); P16(out, time); P16(out, date);
        P32(out, crc); P32(out, (uint32_t)data.size()); P32(out, (uint32_t)data.size());
        P16(out, (uint16_t)name.size()); P16(out, 0); out += name; out += data;
        P32(cd, 0x02014b50); P16(cd, 20); P16(cd, 20); P16(cd, 0); P16(cd, 0); P16(cd, time); P16(cd, date);
        P32(cd, crc); P32(cd, (uint32_t)data.size()); P32(cd, (uint32_t)data.size());
        P16(cd, (uint16_t)name.size()); P16(cd, 0); P16(cd, 0); P16(cd, 0); P16(cd, 0); P32(cd, 0); P32(cd, off); cd += name;
        count++;
    }
    std::string Finish() {
        uint32_t cdOff = (uint32_t)out.size();
        std::string r = out + cd;
        P32(r, 0x06054b50); P16(r, 0); P16(r, 0); P16(r, (uint16_t)count); P16(r, (uint16_t)count);
        P32(r, (uint32_t)cd.size()); P32(r, cdOff); P16(r, 0);
        return r;
    }
};
} // namespace

// ------------------------------------------------------------------ DOCX
static std::string X(const std::wstring& s) {          // XML-escaped UTF-8, invalid XML chars dropped
    std::wstring c;
    for (wchar_t ch : s) if (ch >= 0x20 || ch == L'\t') c += ch;
    std::string u = U8(c), o;
    for (char ch : u) {
        switch (ch) { case '&': o += "&amp;"; break; case '<': o += "&lt;"; break; case '>': o += "&gt;"; break; case '"': o += "&quot;"; break; default: o += ch; }
    }
    return o;
}

namespace {
struct Docx {
    std::string body;
    std::vector<std::pair<std::string, std::string>> media;   // name, png bytes
    int pic = 0;
    void P(const std::wstring& t, const char* style = nullptr, bool bold = false, const char* color = nullptr) {
        body += "<w:p>";
        if (style) body += std::string("<w:pPr><w:pStyle w:val=\"") + style + "\"/></w:pPr>";
        Run(t, bold, color);
        body += "</w:p>";
    }
    void Run(const std::wstring& t, bool bold = false, const char* color = nullptr, const char* shade = nullptr) {
        body += "<w:r>";
        if (bold || color || shade) {
            body += "<w:rPr>";
            if (bold) body += "<w:b/>";
            if (color) body += std::string("<w:color w:val=\"") + color + "\"/>";
            if (shade) body += std::string("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"") + shade + "\"/>";
            body += "</w:rPr>";
        }
        body += "<w:t xml:space=\"preserve\">" + X(t) + "</w:t></w:r>";
    }
    void Table(const std::vector<std::vector<std::wstring>>& rows, const std::vector<int>& widths, bool header) {
        body += "<w:tbl><w:tblPr><w:tblStyle w:val=\"Grid\"/><w:tblW w:w=\"5000\" w:type=\"pct\"/></w:tblPr><w:tblGrid>";
        for (int w : widths) body += "<w:gridCol w:w=\"" + std::to_string(w) + "\"/>";
        body += "</w:tblGrid>";
        for (size_t r = 0; r < rows.size(); r++) {
            body += "<w:tr>";
            if (r == 0 && header) body += "<w:trPr><w:tblHeader/></w:trPr>";
            for (size_t c = 0; c < rows[r].size(); c++) {
                body += "<w:tc><w:tcPr><w:tcW w:w=\"" + std::to_string(c < widths.size() ? widths[c] : 1000) + "\" w:type=\"dxa\"/>";
                if (r == 0 && header) body += "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"1E5AAA\"/>";
                body += "</w:tcPr><w:p><w:pPr><w:pStyle w:val=\"Cell\"/></w:pPr>";
                const std::wstring& t = rows[r][c];
                const char* sevColor = nullptr;
                if (!header || r) {
                    if (t == L"High") sevColor = "C62828"; else if (t == L"Medium") sevColor = "B26A00"; else if (t == L"Low") sevColor = "1E5AAA";
                }
                Run(t, (r == 0 && header) || sevColor, (r == 0 && header) ? "FFFFFF" : sevColor);
                body += "</w:p></w:tc>";
            }
            body += "</w:tr>";
        }
        body += "</w:tbl>";
        P(L"");
    }
    void Code(const std::vector<std::wstring>& lines) { for (auto& l : lines) P(l, "Code"); }
    void Image(const Bytes& png, float wPt, float hPt) {
        if (png.empty()) return;
        pic++;
        std::string name = "image" + std::to_string(pic) + ".png";
        media.push_back({ name, std::string(png.begin(), png.end()) });
        float maxW = 468, maxH = 620, s = 1;
        if (wPt > maxW) s = maxW / wPt;
        if (hPt * s > maxH) s = maxH / hPt;
        long long cx = (long long)(wPt * s * 12700), cy = (long long)(hPt * s * 12700);
        std::string ext = "<wp:extent cx=\"" + std::to_string(cx) + "\" cy=\"" + std::to_string(cy) + "\"/>";
        std::string id = std::to_string(pic), rid = "rIdImg" + id;
        body += "<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr><w:r><w:drawing><wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\">" + ext +
                "<wp:docPr id=\"" + id + "\" name=\"Diagram " + id + "\"/><a:graphic xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\">"
                "<a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:pic xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">"
                "<pic:nvPicPr><pic:cNvPr id=\"" + id + "\" name=\"" + name + "\"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed=\"" + rid + "\"/>"
                "<a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"" + std::to_string(cx) +
                "\" cy=\"" + std::to_string(cy) + "\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic>"
                "</wp:inline></w:drawing></w:r></w:p>";
    }
};
} // namespace

static const char* kStyles =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
    "<w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
    "<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:cs=\"Calibri\"/><w:sz w:val=\"20\"/></w:rPr></w:rPrDefault>"
    "<w:pPrDefault><w:pPr><w:spacing w:after=\"80\"/></w:pPr></w:pPrDefault></w:docDefaults>"
    "<w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/></w:style>"
    "<w:style w:type=\"paragraph\" w:styleId=\"Title\"><w:name w:val=\"Title\"/><w:basedOn w:val=\"Normal\"/><w:pPr><w:spacing w:after=\"120\"/></w:pPr>"
    "<w:rPr><w:b/><w:color w:val=\"1E5AAA\"/><w:sz w:val=\"40\"/></w:rPr></w:style>"
    "<w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/>"
    "<w:pPr><w:keepNext/><w:spacing w:before=\"280\" w:after=\"100\"/><w:pBdr><w:bottom w:val=\"single\" w:sz=\"6\" w:space=\"1\" w:color=\"1E5AAA\"/></w:pBdr><w:outlineLvl w:val=\"0\"/></w:pPr>"
    "<w:rPr><w:b/><w:color w:val=\"1E5AAA\"/><w:sz w:val=\"28\"/></w:rPr></w:style>"
    "<w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/>"
    "<w:pPr><w:keepNext/><w:spacing w:before=\"200\" w:after=\"60\"/><w:outlineLvl w:val=\"1\"/></w:pPr><w:rPr><w:b/><w:color w:val=\"333333\"/><w:sz w:val=\"23\"/></w:rPr></w:style>"
    "<w:style w:type=\"paragraph\" w:styleId=\"Code\"><w:name w:val=\"Code\"/><w:basedOn w:val=\"Normal\"/><w:pPr><w:spacing w:after=\"0\" w:line=\"220\" w:lineRule=\"auto\"/>"
    "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"F4F6F8\"/></w:pPr><w:rPr><w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\" w:cs=\"Consolas\"/><w:sz w:val=\"16\"/></w:rPr></w:style>"
    "<w:style w:type=\"paragraph\" w:styleId=\"Cell\"><w:name w:val=\"Cell\"/><w:basedOn w:val=\"Normal\"/><w:pPr><w:spacing w:after=\"0\"/></w:pPr><w:rPr><w:sz w:val=\"18\"/></w:rPr></w:style>"
    "<w:style w:type=\"table\" w:styleId=\"Grid\"><w:name w:val=\"Grid\"/><w:tblPr><w:tblBorders>"
    "<w:top w:val=\"single\" w:sz=\"4\" w:color=\"C8CED8\"/><w:left w:val=\"single\" w:sz=\"4\" w:color=\"C8CED8\"/>"
    "<w:bottom w:val=\"single\" w:sz=\"4\" w:color=\"C8CED8\"/><w:right w:val=\"single\" w:sz=\"4\" w:color=\"C8CED8\"/>"
    "<w:insideH w:val=\"single\" w:sz=\"4\" w:color=\"C8CED8\"/><w:insideV w:val=\"single\" w:sz=\"4\" w:color=\"C8CED8\"/></w:tblBorders>"
    "<w:tblCellMar><w:left w:w=\"80\" w:type=\"dxa\"/><w:right w:w=\"80\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr></w:style>"
    "</w:styles>";

static std::string BuildDocx(const Document& d, const Analysis& a, const ReportOptions& o) {
    Docx x;
    x.P(L"OleViewer analysis report", "Title");
    x.P(a.fileName + L"   \x2022   " + Now() + L"   \x2022   OleViewer " OLEVIEW_VERSION);
    x.body += "<w:p>";
    const char* vc = a.score >= 60 ? "C62828" : a.score >= 15 ? "B26A00" : "2E7D32";
    x.Run(L"Verdict: ", true);
    x.Run(L" " + a.verdict + L" ", true, "FFFFFF", vc);
    x.Run(L"   risk score " + std::to_wstring(a.score) + L"/100");
    x.body += "</w:p>";

    x.P(L"File", "Heading1");
    x.Table({ { L"Name", a.fileName }, { L"Path", a.filePath }, { L"Size", Num(a.fileSize) + L" bytes" }, { L"Format", a.format },
              { L"MD5", a.md5 }, { L"SHA-1", a.sha1 }, { L"SHA-256", a.sha256 },
              { L"Contents", std::to_wstring(a.storages) + L" storages, " + std::to_wstring(a.streams) + L" streams, " + std::to_wstring(a.parts) +
                L" parts, " + std::to_wstring(a.macros) + L" macro module(s), " + std::to_wstring(a.objects) + L" embedded object(s)" } },
            { 1700, 7600 }, false);

    x.P(L"Findings (" + std::to_wstring(a.findings.size()) + L")", "Heading1");
    if (a.findings.empty()) x.P(L"No indicators found.");
    else {
        std::vector<std::vector<std::wstring>> rows{ { L"Severity", L"Category", L"Finding", L"Location" } };
        for (auto& f : a.findings) rows.push_back({ SeverityName(f.sev), f.category, f.title + (f.detail.empty() ? L"" : L"\n" + f.detail), f.location });
        x.Table(rows, { 1000, 1500, 4300, 2500 }, true);
    }
    x.P(L"Indicators of compromise (" + std::to_wstring(a.iocs.size()) + L")", "Heading1");
    if (a.iocs.empty()) x.P(L"None.");
    else {
        std::vector<std::vector<std::wstring>> rows{ { L"Type", L"Value", L"Found in" } };
        for (auto& i : a.iocs) rows.push_back({ i.type, i.value, i.location });
        x.Table(rows, { 900, 5600, 2800 }, true);
    }
    if (!a.deobf.chains.empty()) {
        x.P(L"Decoded commands (" + std::to_wstring(a.deobf.chains.size()) + L")", "Heading1");
        x.P(L"Decoded without running anything: string expressions were evaluated and each hidden layer peeled off.");
        size_t k = 0;
        for (auto& c : a.deobf.chains) {
            x.P(ChainTitle(d, c, ++k), "Heading2");
            for (size_t i = 0; i < c.layers.size(); i++) {
                x.P(L"Layer " + std::to_wstring(i + 1) + L": " + c.layers[i].title);
                x.Code(SourceLines(Clip(c.layers[i].text, 4000)));
            }
        }
    }
    if (o.includeDiagrams) {
        for (const Graph* g : { &a.oleFlow, &a.macroFlow }) {
            x.P(g->title, "Heading1");
            if (g->nodes.empty()) { x.P(g == &a.macroFlow ? L"No VBA macros." : L"Nothing to show."); continue; }
            Bytes png;
            if (RenderGraphPng(*g, 2.0f, png)) x.Image(png, g->width, g->height);
            else x.Code(SourceLines(GraphToText(*g)));
        }
    }
    x.P(L"Structure", "Heading1");
    {
        std::vector<std::vector<std::wstring>> rows{ { L"Path", L"Kind", L"Size", L"SHA-256" } };
        for (int id : TreeOrder(d)) {
            const Node& n = d.Get(id);
            rows.push_back({ std::wstring(2 * Depth(d, id), L' ') + n.name, Document::KindName(n.kind), n.hasData ? Num(n.data.size()) : L"-", NodeSha(a, id) });
        }
        x.Table(rows, { 3600, 900, 1000, 3800 }, true);
    }
    for (auto& xp : d.Exploits()) {
        x.P(L"Exploit code: " + RelPath(d.Get(xp->asmNode)), "Heading2");
        for (auto& st : xp->run.steps) x.P(L"\x2022 " + st);
        x.P(L"Emulation ended: " + xp->run.stop);
        if (o.includeSource) x.Code(SourceLines(d.Get(xp->asmNode).text));
    }
    for (int m : a.xlmSheets) {
        x.P(L"Excel 4.0 macro sheet: " + RelPath(d.Get(m)), "Heading2");
        x.P(d.Get(m).info);
        if (o.includeSource) x.Code(SourceLines(d.Get(m).text));
    }
    for (int m : a.modules) {
        x.P(L"VBA module: " + RelPath(d.Get(m)), "Heading2");
        std::vector<std::vector<std::wstring>> rows{ { L"Procedure", L"Line", L"Calls", L"Suspicious use" } };
        for (auto& p : a.procs) {
            if (p.module != m) continue;
            std::wstring calls, uses;
            for (int c : p.calls) calls += (calls.empty() ? L"" : L", ") + a.procs[c].name;
            for (auto& u : p.apis) uses += (uses.empty() ? L"" : L", ") + u;
            rows.push_back({ p.kind + L" " + p.name + (p.autoExec ? L"  (auto-exec)" : L""), std::to_wstring(p.line), calls, uses });
        }
        if (rows.size() > 1) x.Table(rows, { 3000, 700, 2600, 3000 }, true);
        if (o.includeSource) x.Code(SourceLines(d.Get(m).text));
    }

    std::string doc = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" "
        "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" "
        "xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\"><w:body>" + x.body +
        "<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1134\" w:right=\"1134\" w:bottom=\"1134\" w:left=\"1134\" w:header=\"567\" w:footer=\"567\" w:gutter=\"0\"/></w:sectPr>"
        "</w:body></w:document>";
    std::string rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rIdStyles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>";
    for (size_t i = 0; i < x.media.size(); i++)
        rels += "<Relationship Id=\"rIdImg" + std::to_string(i + 1) + "\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/" + x.media[i].first + "\"/>";
    rels += "</Relationships>";

    ZipOut z;
    z.Add("[Content_Types].xml", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>"
        "<Default Extension=\"png\" ContentType=\"image/png\"/>"
        "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
        "<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>"
        "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/></Types>");
    z.Add("_rels/.rels", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
        "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/></Relationships>");
    z.Add("docProps/core.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" "
        "xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>OleViewer report - " + X(a.fileName) + "</dc:title><dc:creator>OleViewer " + U8(OLEVIEW_VERSION) + "</dc:creator></cp:coreProperties>");
    z.Add("word/document.xml", doc);
    z.Add("word/styles.xml", kStyles);
    z.Add("word/_rels/document.xml.rels", rels);
    for (auto& m : x.media) z.Add("word/media/" + m.first, m.second);
    return z.Finish();
}

// ------------------------------------------------------------------ PDF
namespace {
std::string PdfStr(const std::wstring& s) {        // WinAnsi literal string
    std::string o = "(";
    for (wchar_t w : s) {
        char c = '?';
        if (w < 0x80) c = (char)w;
        else { BOOL used; char b[4]; if (WideCharToMultiByte(1252, 0, &w, 1, b, 4, "?", &used) == 1) c = b[0]; }
        unsigned char u = (unsigned char)c;
        if (c == '(' || c == ')' || c == '\\') { o += '\\'; o += c; }
        else if (u < 32) o += ' ';
        else if (u > 126) { char b[6]; sprintf_s(b, "\\%03o", u); o += b; }
        else o += c;
    }
    return o + ")";
}
void AF(std::string& o, double v) {               // compact number: 2 decimals, trailing zeros trimmed
    char b[32]; int n = sprintf_s(b, "%.2f", v);
    while (n > 1 && b[n - 1] == '0') n--;
    if (b[n - 1] == '.') n--;
    if (n == 2 && b[0] == '-' && b[1] == '0') { b[0] = '0'; n = 1; }
    o.append(b, n);
}
// Small appender keeping the content-stream code compact:
//   %f number  %c colour (0xRRGGBB -> "r g b")  %s const char*  %t std::string*  %d int
void Ap(std::string& o, const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    for (const char* p = fmt; *p; p++) {
        if (*p != '%') { o += *p; continue; }
        switch (*++p) {
        case 'f': AF(o, va_arg(ap, double)); break;
        case 'c': { uint32_t c = va_arg(ap, uint32_t); AF(o, ((c >> 16) & 255) / 255.0); o += ' '; AF(o, ((c >> 8) & 255) / 255.0); o += ' '; AF(o, (c & 255) / 255.0); break; }
        case 's': o += va_arg(ap, const char*); break;
        case 't': o += *va_arg(ap, const std::string*); break;
        case 'd': o += std::to_string(va_arg(ap, int)); break;
        default: o += *p;
        }
    }
    va_end(ap);
}

const float PW = 595, PH = 842, ML = 50, MR = 50, MT = 56, MB = 56, CW = PW - ML - MR;

class PdfCanvas : public Canvas {
public:
    std::string* out;
    void RoundRect(float x, float y, float w, float h, float r, uint32_t fill, uint32_t stroke, float sw, bool dashed) override {
        float k = r * 0.5523f;
        std::string& o = *out;
        Ap(o, "%c rg %c RG %f w %s %f %f m %f %f l %f %f %f %f %f %f c ", fill, stroke, sw, dashed ? "[3 2] 0 d" : "[] 0 d",
           x + r, y, x + w - r, y, x + w - r + k, y, x + w, y + r - k, x + w, y + r);
        Ap(o, "%f %f l %f %f %f %f %f %f c %f %f l ", x + w, y + h - r, x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h, x + r, y + h);
        Ap(o, "%f %f %f %f %f %f c %f %f l %f %f %f %f %f %f c h B\n", x + r - k, y + h, x, y + h - r + k, x, y + h - r, x, y + r,
           x, y + r - k, x + r - k, y, x + r, y);
    }
    void Bezier(const float* p, uint32_t color, float width, bool dashed) override {
        Ap(*out, "%c RG %f w %s %f %f m %f %f %f %f %f %f c S\n", color, width, dashed ? "[3 2] 0 d" : "[] 0 d",
           p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
    }
    void Triangle(const float* p, uint32_t color) override {
        Ap(*out, "%c rg %f %f m %f %f l %f %f l h f\n", color, p[0], p[1], p[2], p[3], p[4], p[5]);
    }
    void Text(float x, float baseline, const std::wstring& s, float size, bool bold, uint32_t color) override {
        // The page matrix flips y; flip the text matrix back so glyphs stay upright.
        std::string str = PdfStr(s);
        Ap(*out, "BT %c rg %s %f Tf 1 0 0 -1 %f %f Tm %t Tj ET\n", color, bold ? "/F2" : "/F1", size, x, baseline, &str);
    }
};

struct Pdf {
    std::vector<std::string> pages;
    float y = 0;                                    // distance from the top of the page
    std::string& Cur() { return pages.back(); }
    void NewPage() { pages.emplace_back(); y = MT; }
    void Need(float h) { if (pages.empty() || y + h > PH - MB) NewPage(); }
    void TextAt(float x, float top, const std::wstring& s, const char* font, float size, uint32_t color) {
        std::string str = PdfStr(s);
        Ap(Cur(), "BT %c rg %s %f Tf %f %f Td %t Tj ET\n", color, font, size, x, PH - top, &str);
    }
    void Rect(float x, float top, float w, float h, uint32_t fill) {
        Ap(Cur(), "%c rg %f %f %f %f re f\n", fill, x, PH - top - h, w, h);
    }
    std::vector<std::wstring> Wrap(const std::wstring& t, float size, bool bold, bool mono, float width) {
        std::vector<std::wstring> lines;
        auto W = [&](const std::wstring& s) { return mono ? s.size() * size * 0.6f : TextWidth(s, size, bold); };
        std::wstring cur;
        size_t i = 0;
        while (i <= t.size()) {
            if (i == t.size() || t[i] == L'\n') { lines.push_back(cur); cur.clear(); i++; continue; }
            size_t j = i;
            if (mono) j = i + 1; else { while (j < t.size() && t[j] != L' ' && t[j] != L'\n') j++; if (j < t.size() && t[j] == L' ') j++; }
            std::wstring word = t.substr(i, j - i);
            if (!cur.empty() && W(cur + word) > width) {
                lines.push_back(cur); cur.clear();
                if (!mono) while (!word.empty() && word[0] == L' ') word.erase(0, 1);
            }
            while (W(word) > width && word.size() > 1) {    // hard-break very long tokens (hashes, URLs)
                size_t k = word.size();
                while (k > 1 && W(word.substr(0, k)) > width) k--;
                lines.push_back(word.substr(0, k)); word.erase(0, k);
            }
            cur += word;
            i = j;
        }
        if (lines.size() > 1 && lines.back().empty()) lines.pop_back();
        return lines;
    }
    void Para(const std::wstring& t, float size = 9.5f, bool bold = false, uint32_t color = 0x222222, float indent = 0, bool mono = false) {
        const char* font = mono ? "/F3" : bold ? "/F2" : "/F1";
        float lh = size * 1.32f;
        for (auto& l : Wrap(t, size, bold, mono, CW - indent)) { Need(lh); TextAt(ML + indent, y + size, l, font, size, color); y += lh; }
    }
    void H1(const std::wstring& t) {
        Need(40); y += 10;
        TextAt(ML, y + 14, t, "/F2", 14, 0x1E5AAA);
        y += 20;
        Ap(Cur(), "%c RG 0.8 w [] 0 d %f %f m %f %f l S\n", 0x1E5AAAu, ML, PH - y, PW - MR, PH - y);
        y += 8;
    }
    void H2(const std::wstring& t) { Need(30); y += 6; TextAt(ML, y + 11, t, "/F2", 11, 0x333333); y += 17; }
    void KV(const std::wstring& k, const std::wstring& v) {
        auto lines = Wrap(v, 9, false, false, CW - 90);
        Need(12.0f * lines.size());
        TextAt(ML, y + 9, k, "/F2", 9, 0x444444);
        for (auto& l : lines) { TextAt(ML + 90, y + 9, l, "/F1", 9, 0x222222); y += 12; }
    }
    void Diagram(const Graph& g, const std::wstring& title) {     // heading kept on the same page as its diagram
        if (g.nodes.empty()) return;
        float s = CW / g.width;
        if (s > 1) s = 1;
        float maxH = PH - MT - MB - 40;
        if (g.height * s > maxH) s = maxH / g.height;
        float h = g.height * s;
        Need(h + 8 + 38);
        H1(title);
        float x0 = ML + (CW - g.width * s) / 2, top = y;
        Ap(Cur(), "q %f 0 0 %f %f %f cm\n", s, -s, x0, PH - top);
        PdfCanvas c; c.out = &Cur();
        DrawGraph(g, c, 0, 0);
        Cur() += "Q\n";
        y += h + 8;
    }
    std::string Finish(const std::wstring& footer, const std::wstring& title) {
        // objects: 1 catalog, 2 pages, 3..5 fonts, 6 info, then (page, content) pairs
        std::vector<std::string> obj(6);
        obj[0] = "<< /Type /Catalog /Pages 2 0 R >>";
        obj[2] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
        obj[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";
        obj[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>";
        obj[5] = "<< /Title " + PdfStr(title) + " /Producer " + PdfStr(L"OleViewer " OLEVIEW_VERSION) + " >>";
        std::string kids;
        for (size_t i = 0; i < pages.size(); i++) {
            std::string c = pages[i];
            wchar_t b[64]; swprintf(b, 64, L"Page %u of %u", (unsigned)(i + 1), (unsigned)pages.size());
            std::string fs = PdfStr(footer), ps = PdfStr(b);
            Ap(c, "%c RG 0.5 w [] 0 d %f %f m %f %f l S\n", 0xC8CED8u, ML, MB - 14, PW - MR, MB - 14);
            Ap(c, "BT %c rg /F1 7.5 Tf %f %f Td %t Tj ET\n", 0x808080u, ML, MB - 26, &fs);
            Ap(c, "BT %c rg /F1 7.5 Tf %f %f Td %t Tj ET\n", 0x808080u, PW - MR - TextWidth(b, 7.5f, false), MB - 26, &ps);
            int pageObj = (int)obj.size() + 1, contObj = pageObj + 1;
            obj.push_back("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents " +
                          std::to_string(contObj) + " 0 R >>");
            obj.push_back("<< /Length " + std::to_string(c.size()) + " >>\nstream\n" + c + "\nendstream");
            kids += std::to_string(pageObj) + " 0 R ";
        }
        obj[1] = "<< /Type /Pages /Kids [" + kids + "] /Count " + std::to_string(pages.size()) + " >>";
        std::string out = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
        std::vector<size_t> offs;
        for (size_t i = 0; i < obj.size(); i++) {
            offs.push_back(out.size());
            out += std::to_string(i + 1) + " 0 obj\n" + obj[i] + "\nendobj\n";
        }
        size_t xref = out.size();
        out += "xref\n0 " + std::to_string(obj.size() + 1) + "\n0000000000 65535 f \n";
        for (size_t o : offs) { char b[24]; sprintf_s(b, "%010zu 00000 n \n", o); out += b; }
        out += "trailer\n<< /Size " + std::to_string(obj.size() + 1) + " /Root 1 0 R /Info 6 0 R >>\nstartxref\n" + std::to_string(xref) + "\n%%EOF\n";
        return out;
    }
};
} // namespace

static std::string BuildPdf(const Document& d, const Analysis& a, const ReportOptions& o) {
    Pdf p;
    p.NewPage();
    // title band
    p.Rect(0, 0, PW, 86, 0x1E5AAA);
    p.TextAt(ML, 40, L"OleViewer analysis report", "/F2", 20, 0xFFFFFF);
    p.TextAt(ML, 60, a.fileName + L"   \x2022   " + Now(), "/F1", 10, 0xDCE6F5);
    p.y = 104;
    uint32_t vc = a.score >= 60 ? 0xC62828 : a.score >= 15 ? 0xB26A00 : 0x2E7D32;
    std::wstring vt = L"  " + a.verdict + L"  ";
    p.Rect(ML, p.y, TextWidth(vt, 11, true) + 4, 18, vc);
    p.TextAt(ML + 2, p.y + 13, vt, "/F2", 11, 0xFFFFFF);
    p.TextAt(ML + TextWidth(vt, 11, true) + 14, p.y + 13, L"Risk score " + std::to_wstring(a.score) + L"/100   \x2022   " +
             std::to_wstring(a.findings.size()) + L" finding(s), " + std::to_wstring(a.iocs.size()) + L" IOC(s)", "/F1", 10, 0x333333);
    p.y += 26;

    p.H1(L"File");
    p.KV(L"Name", a.fileName); p.KV(L"Path", a.filePath); p.KV(L"Size", Num(a.fileSize) + L" bytes"); p.KV(L"Format", a.format);
    p.KV(L"MD5", a.md5); p.KV(L"SHA-1", a.sha1); p.KV(L"SHA-256", a.sha256);
    p.KV(L"Contents", std::to_wstring(a.storages) + L" storages, " + std::to_wstring(a.streams) + L" streams, " + std::to_wstring(a.parts) + L" parts, " +
                      std::to_wstring(a.macros) + L" macro module(s), " + std::to_wstring(a.objects) + L" embedded object(s)");

    p.H1(L"Findings (" + std::to_wstring(a.findings.size()) + L")");
    if (a.findings.empty()) p.Para(L"No indicators found.");
    for (auto& f : a.findings) {
        uint32_t c = f.sev == SEV_HIGH ? 0xC62828 : f.sev == SEV_MEDIUM ? 0xB26A00 : f.sev == SEV_LOW ? 0x1E5AAA : 0x6B7385;
        std::wstring tag = SeverityName(f.sev);
        auto lines = p.Wrap(f.category + L": " + f.title, 9.5f, true, false, CW - 58);
        p.Need(14.0f * lines.size() + 12);
        p.Rect(ML, p.y + 1, 48, 12, c);
        p.TextAt(ML + (48 - TextWidth(tag, 8, true)) / 2, p.y + 10, tag, "/F2", 8, 0xFFFFFF);
        for (auto& l : lines) { p.TextAt(ML + 58, p.y + 10, l, "/F2", 9.5f, 0x222222); p.y += 13; }
        std::wstring det = f.detail + (f.location.empty() ? L"" : (f.detail.empty() ? L"" : L"  \x2022  ") + f.location);
        if (!det.empty()) p.Para(det, 8.5f, false, 0x5A6270, 58);
        p.y += 4;
    }
    p.H1(L"Indicators of compromise (" + std::to_wstring(a.iocs.size()) + L")");
    if (a.iocs.empty()) p.Para(L"None.");
    for (auto& i : a.iocs) p.Para(i.type + L"   " + i.value + L"   (" + i.location + L")", 8.5f, false, 0x222222, 0, true);
    if (!a.deobf.chains.empty()) {
        p.H1(L"Decoded commands (" + std::to_wstring(a.deobf.chains.size()) + L")");
        p.Para(L"Decoded without running anything: string expressions were evaluated and each hidden layer peeled off.", 8.5f, false, 0x5A6270);
        size_t k = 0;
        for (auto& c : a.deobf.chains) {
            p.H2(ChainTitle(d, c, ++k));
            for (size_t i = 0; i < c.layers.size(); i++) {
                p.Para(L"Layer " + std::to_wstring(i + 1) + L": " + c.layers[i].title, 8.5f, true, 0x1E5AAA);
                p.Para(Clip(c.layers[i].text, 4000), 7, false, 0x1F2328, 0, true);
            }
        }
    }

    if (o.includeDiagrams) {
        if (a.oleFlow.nodes.empty()) { p.H1(L"OLE flow"); p.Para(L"Nothing to show."); } else p.Diagram(a.oleFlow, L"OLE flow");
        if (a.macroFlow.nodes.empty()) { p.H1(L"Macro flow"); p.Para(L"No VBA macros."); } else p.Diagram(a.macroFlow, L"Macro flow");
    }
    p.H1(L"Structure");
    for (int id : TreeOrder(d)) {
        const Node& n = d.Get(id);
        std::wstring s = std::wstring(2 * Depth(d, id), L' ') + n.name;
        if (s.size() < 44) s.append(44 - s.size(), L' ');
        wchar_t b[64]; swprintf(b, 64, L" %-8s %10s ", Document::KindName(n.kind).c_str(), n.hasData ? Num(n.data.size()).c_str() : L"-");
        std::wstring sha = NodeSha(a, id);
        p.Para(s + b + (sha.size() > 16 ? sha.substr(0, 16) + L"..." : sha), 7, false, 0x222222, 0, true);
    }
    for (auto& xp : d.Exploits()) {
        p.H2(L"Exploit code: " + RelPath(d.Get(xp->asmNode)));
        for (auto& st : xp->run.steps) p.Para(L"- " + st, 8.5f, false, 0x333333, 8);
        p.Para(L"Emulation ended: " + xp->run.stop, 8.5f, false, 0x333333, 8);
        if (o.includeSource) { p.y += 4; for (auto& l : SourceLines(d.Get(xp->asmNode).text)) p.Para(l, 7, false, 0x1F2328, 0, true); }
    }
    for (int m : a.xlmSheets) {
        p.H2(L"Excel 4.0 macro sheet: " + RelPath(d.Get(m)));
        p.Para(d.Get(m).info, 8.5f, false, 0x333333, 8);
        if (o.includeSource) {
            p.y += 4;
            int ln = 1;
            for (auto& l : SourceLines(d.Get(m).text)) { wchar_t b[16]; swprintf(b, 16, L"%4d  ", ln++); p.Para(b + l, 7, false, 0x1F2328, 0, true); }
        }
    }
    for (int m : a.modules) {
        p.H2(L"VBA module: " + RelPath(d.Get(m)));
        for (auto& pr : a.procs) {
            if (pr.module != m) continue;
            std::wstring s = pr.kind + L" " + pr.name + L" (line " + std::to_wstring(pr.line) + L")" + (pr.autoExec ? L" - auto-exec" : L"");
            if (!pr.calls.empty()) { s += L"; calls"; for (int c : pr.calls) s += L" " + a.procs[c].name; }
            if (!pr.apis.empty()) { s += L"; uses"; for (auto& x : pr.apis) s += L" " + x; }
            p.Para(s, 8.5f, false, pr.autoExec ? 0x2E7D32 : 0x333333, 8);
        }
        if (o.includeSource) {
            p.y += 4;
            int ln = 1;
            for (auto& l : SourceLines(d.Get(m).text)) {
                wchar_t b[16]; swprintf(b, 16, L"%4d  ", ln++);
                p.Para(b + l, 7, false, 0x1F2328, 0, true);
            }
        }
    }
    return p.Finish(L"OleViewer " OLEVIEW_VERSION L" report  \x2022  " + a.fileName + L"  \x2022  SHA-256 " + a.sha256.substr(0, 16) + L"...",
                    L"OleViewer report - " + a.fileName);
}

// ------------------------------------------------------------------ entry
bool WriteReport(const Document& d, const Analysis& a, const std::wstring& path, ReportFormat f, const ReportOptions& o, std::wstring& err) {
    switch (f) {
    case RF_TEXT: return WriteFileBytes(path, U8(BuildText(d, a, o)), err);
    case RF_JSON: return WriteFileBytes(path, BuildJson(d, a, o), err);
    case RF_DOCX: return WriteFileBytes(path, BuildDocx(d, a, o), err);
    case RF_PDF:  return WriteFileBytes(path, BuildPdf(d, a, o), err);
    }
    err = L"Unknown report format";
    return false;
}
