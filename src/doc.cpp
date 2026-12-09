// doc.cpp - builds the node tree for OLE / OOXML / RTF documents
#include <windows.h>
#include "doc.h"
#include "zip.h"
#include "xlm.h"
#include "rtf.h"
#include "shellcode.h"
#include <cstring>
#include <cstdio>
#include <map>
#include <algorithm>

static inline uint16_t U16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
static const int kMaxDepth = 6;

std::wstring Widen(const std::string& s, unsigned cp) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) { cp = 1252; n = MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), nullptr, 0); }
    std::wstring w(n, 0);
    MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

static std::wstring Printable(const std::wstring& s) {
    std::wstring r;
    for (wchar_t c : s) {
        if (c < 32) { wchar_t b[8]; swprintf(b, 8, L"[%u]", (unsigned)c); r += b; }
        else r += c;
    }
    return r;
}

static std::wstring ClsidStr(const uint8_t* c) {
    bool zero = true;
    for (int i = 0; i < 16; i++) if (c[i]) zero = false;
    if (zero) return L"";
    wchar_t b[64];
    swprintf(b, 64, L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", U32(c), U16(c + 4), U16(c + 6),
             c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]);
    return b;
}

static std::wstring FileTimeStr(uint64_t t) {
    if (!t) return L"";
    FILETIME ft; ft.dwLowDateTime = (DWORD)t; ft.dwHighDateTime = (DWORD)(t >> 32);
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&ft, &st)) return L"";
    wchar_t b[40];
    swprintf(b, 40, L"%04u-%02u-%02u %02u:%02u:%02u UTC", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}

std::wstring Document::KindName(NodeKind k) {
    switch (k) {
    case NK_ROOT: return L"root"; case NK_STORAGE: return L"storage"; case NK_STREAM: return L"stream";
    case NK_FOLDER: return L"folder"; case NK_PART: return L"part"; case NK_PAYLOAD: return L"payload";
    case NK_VBA: return L"vba"; case NK_OBJECT: return L"object"; case NK_XLM: return L"xlm"; case NK_ASM: return L"asm"; case NK_VARS: return L"vars";
    }
    return L"?";
}

std::wstring Document::SafeFileName(const std::wstring& s) {
    std::wstring r;
    for (wchar_t c : s) r += (c < 32 || wcschr(L"<>:\"/\\|?*", c)) ? L'_' : c;
    while (!r.empty() && (r.back() == L'.' || r.back() == L' ')) r.pop_back();
    if (r.empty()) r = L"_";
    return r;
}

int Document::Add(int parent, NodeKind k, const std::wstring& name) {
    Node n;
    n.name = Printable(name);
    n.kind = k;
    n.parent = parent;
    n.path = parent >= 0 ? m_nodes[parent].path + L"/" + n.name : n.name;
    m_nodes.push_back(n);
    int id = (int)m_nodes.size() - 1;
    if (parent >= 0) m_nodes[parent].children.push_back(id);
    return id;
}

int Document::Find(const std::wstring& path) const {
    std::wstring p = path;
    for (auto& c : p) if (c == L'\\') c = L'/';
    while (!p.empty() && p[0] == L'/') p.erase(0, 1);
    for (size_t i = 0; i < m_nodes.size(); i++) if (m_nodes[i].path == p) return (int)i;
    for (size_t i = 0; i < m_nodes.size(); i++) if (!_wcsicmp(m_nodes[i].path.c_str(), p.c_str())) return (int)i;
    // allow omitting the root component
    for (size_t i = 0; i < m_nodes.size(); i++) {
        const std::wstring& q = m_nodes[i].path;
        size_t s = q.find(L'/');
        if (s != std::wstring::npos && !_wcsicmp(q.c_str() + s + 1, p.c_str())) return (int)i;
    }
    return -1;
}

bool Document::Load(const std::wstring& file, std::wstring& err) {
    m_nodes.clear(); m_books.clear(); m_rtf.clear(); m_exploits.clear(); m_docVars.clear(); m_varDrops.clear(); m_file = file; m_format.clear();
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = L"Cannot open file"; return false; }
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    if (sz.QuadPart > 0x7FFFFFFF) { CloseHandle(h); err = L"File too large"; return false; }
    Bytes data((size_t)sz.QuadPart);
    DWORD rd = 0;
    BOOL ok = data.empty() || ReadFile(h, data.data(), (DWORD)data.size(), &rd, nullptr);
    CloseHandle(h);
    if (!ok || rd != data.size()) { err = L"Read error"; return false; }

    const wchar_t* base = wcsrchr(file.c_str(), L'\\');
    int root = Add(-1, NK_ROOT, base ? base + 1 : file);
    m_nodes[root].hasData = true;
    if (Cfb::IsCfb(data.data(), data.size())) m_format = L"OLE Compound File";
    else if (ZipIsZip(data.data(), data.size())) m_format = L"Office Open XML (ZIP)";
    else if (data.size() > 5 && !memcmp(data.data(), "{\\rt", 4)) m_format = L"Rich Text Format";
    else { m_format = L"Unknown"; err = L"Unrecognized format (not OLE, OOXML or RTF)"; }
    m_nodes[root].info = m_format;
    AddContainer(root, data, 0);          // 'data' stays put while m_nodes grows
    AddDocVars(root, data);
    DecodeVarDrops();
    m_nodes[root].data.swap(data);
    return true;
}

void Document::AddContainer(int parent, const Bytes& data, int depth) {
    if (depth > kMaxDepth) return;
    if (Cfb::IsCfb(data.data(), data.size())) AddCfb(parent, data, depth);
    else if (ZipIsZip(data.data(), data.size())) AddZip(parent, data, depth);
    else if (data.size() > 5 && !memcmp(data.data(), "{\\rt", 4)) AddRtf(parent, data, depth);
}

// ------------------------------------------------------------------ OLE
void Document::AddCfb(int parent, const Bytes& data, int depth) {
    Cfb cfb;
    std::wstring err;
    if (!cfb.Open(data, err)) { m_nodes[parent].info += L" [CFB error: " + err + L"]"; return; }
    wchar_t b[96];
    swprintf(b, 96, L" | CFB v%u, sector %u", cfb.MajorVersion(), cfb.SectorSize());
    m_nodes[parent].info += b;
    std::wstring rc = ClsidStr(cfb.Entries()[0].clsid);
    if (!rc.empty()) m_nodes[parent].info += L", CLSID " + rc;

    // Breadth of recursion: (dir id, node id)
    std::vector<std::pair<uint32_t, int>> work;
    work.push_back({ 0u, parent });
    std::vector<uint8_t> done(cfb.Entries().size(), 0);
    while (!work.empty()) {
        auto w = work.back(); work.pop_back();
        if (done[w.first]) continue;
        done[w.first] = 1;
        uint32_t vbaId = 0xFFFFFFFF;
        for (uint32_t c : cfb.Children(w.first)) {
            const CfbEntry& e = cfb.Entries()[c];
            if (e.type == 1) {
                int n = Add(w.second, NK_STORAGE, e.name);
                std::wstring cl = ClsidStr(e.clsid), t = FileTimeStr(e.mtime);
                m_nodes[n].info = L"Storage";
                if (!cl.empty()) m_nodes[n].info += L", CLSID " + cl;
                if (!t.empty()) m_nodes[n].info += L", modified " + t;
                if (e.name == L"VBA") vbaId = c;
                work.push_back({ c, n });
            } else {
                int n = Add(w.second, NK_STREAM, e.name);
                Node& nd = m_nodes[n];
                nd.hasData = cfb.ReadStream(c, nd.data);
                swprintf(b, 96, L"Stream, %llu bytes, start sector %u", (unsigned long long)e.size, e.start);
                nd.info = b;
                if (!nd.hasData) nd.info += L" [read error]";
                Probe(n, depth);
            }
        }
        if (vbaId != 0xFFFFFFFF) {
            // find node id of the VBA storage we just added
            for (int ch : m_nodes[w.second].children)
                if (m_nodes[ch].kind == NK_STORAGE && m_nodes[ch].name == L"VBA") { AddVba(ch, cfb, vbaId); break; }
        }
    }
}

// Ole10Native: embedded "Package" objects (files dropped into documents)
static bool ParseOle10Native(const Bytes& d, std::wstring& label, std::wstring& src, Bytes& payload) {
    size_t n = d.size(), p = 6;
    if (n < 10) return false;
    auto cstr = [&](std::string& s) { s.clear(); while (p < n && d[p]) s += (char)d[p++]; if (p >= n) return false; p++; return true; };
    std::string a, b, c;
    if (!cstr(a) || !cstr(b)) return false;
    if (p + 8 > n) return false;
    p += 4;                                      // reserved/unknown
    uint32_t tl = U32(&d[p]); p += 4;
    if (tl > n - p) return false;
    c.assign((const char*)&d[p], tl ? tl - 1 : 0); p += tl;
    if (p + 4 > n) return false;
    uint32_t sz = U32(&d[p]); p += 4;
    if (sz > n - p) sz = (uint32_t)(n - p);
    payload.assign(d.begin() + p, d.begin() + p + sz);
    label = Widen(a, CP_ACP);
    src = Widen(c.empty() ? b : c, CP_ACP);
    return true;
}

void Document::Probe(int node, int depth) {
    // NB: never hold a Node& across Add() - the vector may reallocate.
    const std::wstring nm = m_nodes[node].name;
    if (!m_nodes[node].hasData || m_nodes[node].data.size() < 8) return;
    if (!_wcsicmp(nm.c_str(), L"[1]Ole10Native")) {
        std::wstring label, src; Bytes pl;
        if (!ParseOle10Native(m_nodes[node].data, label, src, pl)) AddExploit(node, true);   // not a Package: maybe code
        else {
            int p = Add(node, NK_PAYLOAD, label.empty() ? L"payload.bin" : label);
            m_nodes[p].hasData = true;
            m_nodes[p].info = L"Embedded file, " + std::to_wstring(pl.size()) + L" bytes, source: " + src;
            m_nodes[p].data = pl;
            AddContainer(p, pl, depth + 1);
        }
        return;
    }
    if (!_wcsicmp(nm.c_str(), L"Equation Native")) AddExploit(node);
    if ((!_wcsicmp(nm.c_str(), L"Workbook") || !_wcsicmp(nm.c_str(), L"Book")) && XlmIsBiff8(m_nodes[node].data)) { AddWorkbook(node); return; }
    const Bytes& d = m_nodes[node].data;
    if (Cfb::IsCfb(d.data(), d.size()) || ZipIsZip(d.data(), d.size())) {
        m_nodes[node].info += Cfb::IsCfb(d.data(), d.size()) ? L" | nested OLE" : L" | nested ZIP";
        Bytes copy = d;   // AddContainer may grow m_nodes
        AddContainer(node, copy, depth + 1);
    } else if (d.size() > 5 && !memcmp(d.data(), "{\\rt", 4) && depth < kMaxDepth) {
        m_nodes[node].info += L" | nested RTF";
        Bytes copy = d;
        AddRtf(node, copy, depth + 1);
    }
}

// ------------------------------------------------------------------ VBA
bool VbaDecompress(const uint8_t* p, size_t n, Bytes& out) {
    out.clear();
    if (n < 1 || p[0] != 1) return false;
    size_t pos = 1;
    while (pos + 2 <= n) {
        uint16_t hdr = U16(p + pos);
        size_t chunkEnd = pos + (hdr & 0x0FFF) + 3;
        bool compressed = (hdr & 0x8000) != 0;
        pos += 2;
        if (chunkEnd > n) chunkEnd = n;
        size_t start = out.size();
        if (!compressed) {
            out.insert(out.end(), p + pos, p + (pos + 4096 < chunkEnd ? pos + 4096 : chunkEnd));
            pos = chunkEnd;
            continue;
        }
        while (pos < chunkEnd) {
            uint8_t flags = p[pos++];
            for (int bit = 0; bit < 8 && pos < chunkEnd; bit++) {
                if (!(flags & (1 << bit))) { out.push_back(p[pos++]); continue; }
                if (pos + 2 > chunkEnd) { pos = chunkEnd; break; }
                uint16_t tok = U16(p + pos); pos += 2;
                size_t diff = out.size() - start;
                int bc = 4;
                while (((size_t)1 << bc) < diff) bc++;
                if (bc > 12) bc = 12;
                uint16_t lenMask = (uint16_t)(0xFFFF >> bc);
                size_t off = (tok >> (16 - bc)) + 1, len = (tok & lenMask) + 3;
                if (off > out.size()) return false;
                size_t from = out.size() - off;
                for (size_t i = 0; i < len; i++) out.push_back(out[from + i]);
            }
        }
    }
    return true;
}

void Document::AddVba(int vbaNode, const Cfb& cfb, uint32_t vbaId) {
    // Locate the "dir" stream and module streams by name among the VBA storage children.
    uint32_t dirId = 0xFFFFFFFF;
    auto kids = cfb.Children(vbaId);
    for (uint32_t c : kids) if (!_wcsicmp(cfb.Entries()[c].name.c_str(), L"dir")) dirId = c;
    if (dirId == 0xFFFFFFFF) return;
    Bytes raw, dir;
    if (!cfb.ReadStream(dirId, raw) || !VbaDecompress(raw.data(), raw.size(), dir)) return;

    struct Mod { std::string name, stream; uint32_t offset = 0; uint16_t type = 0; };
    std::vector<Mod> mods;
    Mod cur;
    unsigned cp = 1252;
    size_t p = 0;
    while (p + 6 <= dir.size()) {
        uint16_t id = U16(&dir[p]);
        uint32_t sz = U32(&dir[p + 2]);
        p += 6;
        if (id == 0x0009) sz = 6;                // PROJECTVERSION: size field lies
        if (sz > dir.size() - p) break;
        const uint8_t* d = &dir[p];
        switch (id) {
        case 0x0003: if (sz >= 2) cp = U16(d); break;
        case 0x0019: cur.name.assign((const char*)d, sz); break;
        case 0x001A: cur.stream.assign((const char*)d, sz); break;
        case 0x0031: if (sz >= 4) cur.offset = U32(d); break;
        case 0x0021: case 0x0022: cur.type = id; break;
        case 0x002B: mods.push_back(cur); cur = Mod(); break;
        }
        p += sz;
    }
    for (auto& m : mods) {
        std::wstring sname = Widen(m.stream, cp);
        for (uint32_t c : kids) {
            if (_wcsicmp(cfb.Entries()[c].name.c_str(), sname.c_str())) continue;
            Bytes s, src;
            if (!cfb.ReadStream(c, s) || m.offset >= s.size()) break;
            if (!VbaDecompress(s.data() + m.offset, s.size() - m.offset, src)) break;
            std::wstring ext = m.type == 0x0021 ? L".bas" : L".cls";
            int n = Add(vbaNode, NK_VBA, Widen(m.name, cp) + ext);
            m_nodes[n].hasData = true;
            m_nodes[n].text = Widen(std::string(src.begin(), src.end()), cp);
            m_nodes[n].data.swap(src);
            m_nodes[n].info = L"VBA macro source (decompressed from stream '" + sname + L"', codepage " + std::to_wstring(cp) + L")";
            m_nodes[n].vbaStream = sname;
            m_nodes[n].codepage = cp;
            break;
        }
    }
}

bool VbaCompress(const uint8_t* src, size_t n, Bytes& out) {
    out.assign(1, 1);                                 // signature
    std::vector<int> head(4096), prev(4096);          // hash chains over 3-byte prefixes, per chunk
    for (size_t pos = 0; pos < n;) {
        size_t end = pos + 4096 < n ? pos + 4096 : n, hdr = out.size(), p = pos;
        std::fill(head.begin(), head.end(), -1);
        auto hash = [&](size_t q) { return ((src[q] << 7) ^ (src[q + 1] << 4) ^ src[q + 2]) & 4095; };
        auto insert = [&](size_t q) { if (q + 2 < end) { int h = hash(q); prev[q - pos] = head[h]; head[h] = (int)(q - pos); } };
        out.push_back(0); out.push_back(0);
        while (p < end) {
            size_t flagPos = out.size();
            out.push_back(0);
            uint8_t flags = 0;
            for (int bit = 0; bit < 8 && p < end; bit++) {
                size_t diff = p - pos, bestLen = 0, bestOff = 0;
                int bc = 4;
                while (((size_t)1 << bc) < diff) bc++;
                if (bc > 12) bc = 12;
                if (diff && p + 2 < end) {
                    size_t maxLen = (size_t)(0xFFFF >> bc) + 3;
                    if (maxLen > end - p) maxLen = end - p;
                    int steps = 0;
                    for (int c = head[hash(p)]; c >= 0 && steps < 512; c = prev[c], steps++) {
                        size_t cp = pos + c, l = 0;
                        while (l < maxLen && src[cp + l] == src[p + l]) l++;
                        if (l > bestLen) { bestLen = l; bestOff = p - cp; if (l == maxLen) break; }
                    }
                }
                if (bestLen >= 3) {
                    uint16_t tok = (uint16_t)(((bestOff - 1) << (16 - bc)) | (bestLen - 3));
                    out.push_back((uint8_t)tok); out.push_back((uint8_t)(tok >> 8));
                    flags |= (uint8_t)(1 << bit);
                    for (size_t k = 0; k < bestLen; k++) insert(p + k);
                    p += bestLen;
                } else { insert(p); out.push_back(src[p++]); }
            }
            out[flagPos] = flags;
        }
        size_t csize = out.size() - hdr - 2;
        if (csize > 4096) {                           // incompressible: raw chunk (must hold exactly 4096 bytes)
            if (end - pos != 4096) return false;
            out.resize(hdr);
            out.push_back(0xFF); out.push_back(0x3F);
            out.insert(out.end(), src + pos, src + end);
        } else {
            uint16_t h = (uint16_t)(0xB000 | (csize - 1));    // compressed, signature 011, size - 3
            out[hdr] = (uint8_t)h; out[hdr + 1] = (uint8_t)(h >> 8);
        }
        pos = end;
    }
    return true;
}

// ------------------------------------------------------------------ macro editing
bool Document::SetVbaSource(int id, const std::wstring& text, std::wstring& err) {
    if (id < 0 || id >= (int)m_nodes.size() || m_nodes[id].kind != NK_VBA) { err = L"Not a VBA module"; return false; }
    Node& n = m_nodes[id];
    std::wstring t;                                   // VBA stores CRLF line ends
    for (size_t i = 0; i < text.size(); i++) {
        wchar_t c = text[i];
        if (c == L'\r') { if (i + 1 < text.size() && text[i + 1] == L'\n') i++; t += L"\r\n"; }
        else if (c == L'\n') t += L"\r\n";
        else t += c;
    }
    if (t == n.text) return true;
    BOOL lossy = FALSE;
    UINT cp = n.codepage ? n.codepage : 1252;
    int len = WideCharToMultiByte(cp, 0, t.data(), (int)t.size(), nullptr, 0, nullptr, cp == CP_UTF8 ? nullptr : &lossy);
    if (len < 0 || (!t.empty() && len == 0)) { err = L"Cannot encode the source in codepage " + std::to_wstring(cp); return false; }
    if (lossy) { err = L"The source contains characters that codepage " + std::to_wstring(cp) + L" cannot store"; return false; }
    Bytes b(len);
    if (len) WideCharToMultiByte(cp, 0, t.data(), (int)t.size(), (char*)b.data(), len, nullptr, nullptr);
    Bytes check;
    if (!VbaCompress(b.data(), b.size(), check)) { err = L"The source cannot be compressed (unusual binary content)"; return false; }
    n.text = t;
    n.data.swap(b);
    n.modified = true;
    if (n.info.find(L"[edited]") == std::wstring::npos) n.info += L" [edited]";
    return true;
}

bool Document::Modified() const {
    for (auto& n : m_nodes) if (n.modified) return true;
    return false;
}

int Document::ContainerOf(int id) const {
    int p = m_nodes[id].parent;
    while (p > 0 && (m_nodes[p].kind == NK_STORAGE || m_nodes[p].kind == NK_FOLDER)) p = m_nodes[p].parent;
    return p;
}

// Directory id of the entry at 'names' (storage path) inside a compound file.
static uint32_t CfbFind(const Cfb& cfb, const std::vector<std::wstring>& names) {
    uint32_t cur = 0;
    for (auto& nm : names) {
        uint32_t next = 0xFFFFFFFF;
        for (uint32_t c : cfb.Children(cur)) if (Printable(cfb.Entries()[c].name) == nm) { next = c; break; }
        if (next == 0xFFFFFFFF) return next;
        cur = next;
    }
    return cur;
}

// Names from (but excluding) 'container' down to 'node'.
static std::vector<std::wstring> RelNames(const std::vector<Node>& nodes, int container, int node) {
    std::vector<std::wstring> v;
    for (int p = node; p != container && p > 0; p = nodes[p].parent) v.insert(v.begin(), nodes[p].name);
    return v;
}

bool Document::RewriteVba(int vbaStorage, const Bytes& base, Bytes& out, std::wstring& err) const {
    Cfb cfb;
    if (!cfb.Open(base, err)) return false;
    int container = ContainerOf(vbaStorage);
    uint32_t vba = CfbFind(cfb, RelNames(m_nodes, container, vbaStorage));
    if (vba == 0xFFFFFFFF) { err = L"VBA storage not found"; return false; }
    uint32_t dirId = 0xFFFFFFFF, projId = 0xFFFFFFFF;
    auto kids = cfb.Children(vba);
    for (uint32_t c : kids) {
        if (!_wcsicmp(cfb.Entries()[c].name.c_str(), L"dir")) dirId = c;
        if (!_wcsicmp(cfb.Entries()[c].name.c_str(), L"_VBA_PROJECT")) projId = c;
    }
    Bytes raw, dir;
    if (dirId == 0xFFFFFFFF || !cfb.ReadStream(dirId, raw) || !VbaDecompress(raw.data(), raw.size(), dir)) { err = L"Cannot read the VBA dir stream"; return false; }

    std::vector<std::pair<uint32_t, Bytes>> rep;
    // Edited modules: stream = compressed source only, MODULEOFFSET = 0.
    unsigned cp = 1252;
    std::string stream;
    size_t offPos = 0;
    for (size_t p = 0; p + 6 <= dir.size();) {
        uint16_t id = U16(&dir[p]);
        uint32_t sz = U32(&dir[p + 2]);
        p += 6;
        if (id == 0x0009) sz = 6;
        if (sz > dir.size() - p) break;
        if (id == 0x0003 && sz >= 2) cp = U16(&dir[p]);
        if (id == 0x001A) stream.assign((const char*)&dir[p], sz);
        if (id == 0x0031 && sz >= 4) offPos = p;
        if (id == 0x002B) {
            std::wstring sname = Widen(stream, cp);
            for (int m : m_nodes[vbaStorage].children) {
                const Node& n = m_nodes[m];
                if (n.kind != NK_VBA || !n.modified || _wcsicmp(n.vbaStream.c_str(), sname.c_str())) continue;
                uint32_t sid = 0xFFFFFFFF;
                for (uint32_t c : kids) if (!_wcsicmp(cfb.Entries()[c].name.c_str(), sname.c_str())) sid = c;
                if (sid == 0xFFFFFFFF || !offPos) { err = L"Module stream not found: " + sname; return false; }
                Bytes comp;
                if (!VbaCompress(n.data.data(), n.data.size(), comp)) { err = L"Cannot compress " + n.name; return false; }
                rep.push_back({ sid, comp });
                dir[offPos] = dir[offPos + 1] = dir[offPos + 2] = dir[offPos + 3] = 0;
            }
            stream.clear(); offPos = 0;
        }
        p += sz;
    }
    Bytes dirComp;
    VbaCompress(dir.data(), dir.size(), dirComp);
    rep.push_back({ dirId, dirComp });
    // _VBA_PROJECT without a performance cache: Office must compile from source (MS-OVBA 2.3.4.1).
    if (projId != 0xFFFFFFFF) rep.push_back({ projId, Bytes{ 0xCC, 0x61, 0xFF, 0xFF, 0x00, 0x00, 0x00 } });
    return cfb.Rewrite(rep, out, err);
}

// Rebuilds 'container' (whose current bytes are 'base') with node 'child' replaced by 'childBytes'.
bool Document::Rebuild(int container, const Bytes& base, int child, const Bytes& childBytes, Bytes& out, std::wstring& err) const {
    const Node& c = m_nodes[child];
    if (c.kind == NK_STREAM && Cfb::IsCfb(base.data(), base.size())) {
        Cfb cfb;
        if (!cfb.Open(base, err)) return false;
        uint32_t id = CfbFind(cfb, RelNames(m_nodes, container, child));
        if (id == 0xFFFFFFFF) { err = L"Stream not found: " + c.path; return false; }
        return cfb.Rewrite({ { id, childBytes } }, out, err);
    }
    if (c.kind == NK_PART && ZipIsZip(base.data(), base.size())) {
        std::vector<std::wstring> names = RelNames(m_nodes, container, child);
        std::wstring rel;
        for (auto& s : names) rel += (rel.empty() ? L"" : L"/") + s;
        std::vector<ZipEntry> ents;
        ZipList(base, ents);
        for (auto& e : ents)
            if (Widen(e.name, CP_UTF8) == rel) return ZipRewrite(base, { { e.name, childBytes } }, out, err);
        err = L"Part not found: " + rel;
        return false;
    }
    err = L"Saving changes inside \"" + m_nodes[container].name + L"\" is not supported (embedded package or RTF object)";
    return false;
}

bool Document::SaveAs(const std::wstring& path, std::wstring& err) const {
    if (m_nodes.empty()) { err = L"No document"; return false; }
    std::map<int, Bytes> pending;                     // container node -> its new bytes
    for (size_t i = 0; i < m_nodes.size(); i++) {
        const Node& n = m_nodes[i];
        if (n.kind != NK_VBA || !n.modified) continue;
        int vs = n.parent, c = ContainerOf(vs);
        if (c < 0 || pending.count(c)) continue;      // RewriteVba handles all edited modules of a project at once
        Bytes outB;
        if (!RewriteVba(vs, m_nodes[c].data, outB, err)) return false;
        pending[c].swap(outB);
    }
    if (pending.empty()) { err = L"There are no changes to save"; return false; }
    // Push changes outwards, deepest container first, until only the root is left.
    for (;;) {
        int deepest = -1, depth = -1;
        for (auto& pr : pending) {
            if (pr.first == 0) continue;
            int d = 0;
            for (int p = pr.first; p > 0; p = m_nodes[p].parent) d++;
            if (d > depth) { depth = d; deepest = pr.first; }
        }
        if (deepest < 0) break;
        int parent = ContainerOf(deepest);
        if (parent < 0) { err = L"Cannot locate the parent container"; return false; }
        Bytes child; child.swap(pending[deepest]);
        pending.erase(deepest);
        const Bytes& base = pending.count(parent) ? pending[parent] : m_nodes[parent].data;
        Bytes outB;
        if (!Rebuild(parent, base, deepest, child, outB, err)) return false;
        pending[parent].swap(outB);
    }
    const Bytes& b = pending[0];
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = L"Cannot create " + path; return false; }
    DWORD w = 0;
    BOOL ok = WriteFile(h, b.data(), (DWORD)b.size(), &w, nullptr);
    CloseHandle(h);
    if (!ok || w != b.size()) { err = L"Write error: " + path; return false; }
    return true;
}

// ------------------------------------------------------------------ OOXML
void Document::AddZip(int parent, const Bytes& data, int depth) {
    std::vector<ZipEntry> ents;
    if (!ZipList(data, ents)) { m_nodes[parent].info += L" [bad ZIP]"; return; }
    for (auto& e : ents) {
        if (!e.name.empty() && e.name.back() == '/') continue;
        std::wstring full = Widen(e.name, CP_UTF8);
        int cur = parent;
        size_t s = 0, slash;
        while ((slash = full.find(L'/', s)) != std::wstring::npos) {
            std::wstring seg = full.substr(s, slash - s);
            int found = -1;
            for (int c : m_nodes[cur].children)
                if (m_nodes[c].kind == NK_FOLDER && m_nodes[c].name == seg) { found = c; break; }
            if (found < 0) { found = Add(cur, NK_FOLDER, seg); m_nodes[found].info = L"Folder"; }
            cur = found;
            s = slash + 1;
        }
        int n = Add(cur, NK_PART, full.substr(s));
        Bytes b;
        bool ok = ZipRead(data, e, b);
        m_nodes[n].hasData = ok;
        m_nodes[n].data.swap(b);
        wchar_t i[128];
        swprintf(i, 128, L"Part, %u bytes (%u compressed, %s)", e.usize, e.csize, e.method == 8 ? L"deflate" : e.method == 0 ? L"stored" : L"unsupported");
        m_nodes[n].info = i;
        if (!ok) m_nodes[n].info += L" [extract error]";
        {   // an RTF file inside a .docx/.xlsx/.pptx: a classic way to smuggle an exploit past scanners that only look at OOXML
            const std::wstring& nm = m_nodes[n].name;
            bool byName = nm.size() > 4 && !_wcsicmp(nm.c_str() + nm.size() - 4, L".rtf");
            bool byData = ok && m_nodes[n].data.size() > 5 && !memcmp(m_nodes[n].data.data(), "{\\rt", 4);
            if (byName || byData) { m_nodes[n].hot = true; m_nodes[n].info += L" | RTF file inside an Office Open XML document"; }
        }
        Probe(n, depth);
    }
}

// ------------------------------------------------------------------ RTF
static int HexVal(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 0x20;
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

void Document::AddRtf(int parent, const Bytes& data, int depth) {
    auto info = std::make_shared<RtfInfo>();
    RtfScan(data, *info);
    for (size_t k = 0; k < info->objects.size(); k++) {
        RtfObject& o = info->objects[k];
        int n = Add(parent, NK_OBJECT, L"objdata #" + std::to_wstring(k + 1));
        o.node = n;
        m_nodes[n].hasData = true;
        m_nodes[n].data = o.data;
        std::wstring i = L"RTF \\objdata, " + std::to_wstring(o.data.size()) + L" bytes";
        if (o.ole.ok) {
            i += o.ole.format == 1 ? L", OLE1 linked object" : o.ole.format == 2 ? L", OLE1 embedded object" : L", OLE1 object";
            i += L", class " + Widen(o.ole.cls, CP_ACP);
            std::string known = Ole1KnownClass(o.ole.cls);
            if (!known.empty() && known != o.ole.cls) i += L" (" + Widen(known, CP_ACP) + L")";
            if (!o.ole.topic.empty()) i += L", topic " + Widen(o.ole.topic, CP_ACP);
        } else i += L" (not a valid OLE1 object)";
        if (o.objupdate) i += L", \\objupdate";
        m_nodes[n].info = i;
        if (o.ole.ok && o.ole.nativeSize) o.nativeNode = AddNative(n, depth);
        else {
            // no OLE1 header: look for a compound file or zip anywhere in the data
            const Bytes& b = m_nodes[n].data;
            for (size_t s = 0; s + 8 < b.size(); s++) {
                if (Cfb::IsCfb(&b[s], b.size() - s) || (ZipIsZip(&b[s], b.size() - s) && s > 0)) {
                    bool cfb = Cfb::IsCfb(&b[s], b.size() - s);
                    int e = Add(n, NK_PAYLOAD, cfb ? L"embedded.ole" : L"embedded.zip");
                    m_nodes[e].hasData = true;
                    m_nodes[e].data.assign(m_nodes[n].data.begin() + s, m_nodes[n].data.end());
                    m_nodes[e].info = L"Embedded container at offset " + std::to_wstring(s);
                    Bytes copy = m_nodes[e].data;
                    AddContainer(e, copy, depth + 1);
                    break;
                }
            }
        }
    }
    for (auto& h : info->hidden) {
        int n = Add(parent, NK_STREAM, L"Hidden data {\\*\\" + Widen(h.word, CP_ACP) + L"}");
        h.node = n;
        m_nodes[n].hasData = true;
        m_nodes[n].data = h.data;
        m_nodes[n].info = L"Hex data in an RTF group that Word ignores, " + std::to_wstring(h.data.size()) + L" bytes";
        const Bytes& b = m_nodes[n].data;
        if (Cfb::IsCfb(b.data(), b.size()) || ZipIsZip(b.data(), b.size())) {
            m_nodes[n].info += Cfb::IsCfb(b.data(), b.size()) ? L" | nested OLE" : L" | nested ZIP";
            Bytes copy = b; AddContainer(n, copy, depth + 1);
        }
    }
    m_rtf.push_back({ parent, info });
}

// Native data of an OLE1 object: Package files, nested compound files, Equation Editor data.
int Document::AddNative(int object, int depth) {
    Ole1 ole;
    if (!Ole1Parse(m_nodes[object].data, ole) || !ole.nativeSize) return -1;
    std::string known = Ole1KnownClass(ole.cls);
    bool equation = !_strnicmp(ole.cls.c_str(), "Equation", 8);
    const uint8_t* nb = m_nodes[object].data.data() + ole.nativeOff;
    bool nested = Cfb::IsCfb(nb, ole.nativeSize) || ZipIsZip(nb, ole.nativeSize);
    std::wstring name = nested ? L"Native data (embedded document)" : equation ? L"Equation Native (native data)" : known == "Package" ? L"[1]Ole10Native (native data)" : L"Native data";
    int nn = Add(object, NK_STREAM, name);
    m_nodes[nn].hasData = true;
    m_nodes[nn].data.assign(m_nodes[object].data.begin() + ole.nativeOff, m_nodes[object].data.begin() + ole.nativeOff + ole.nativeSize);
    m_nodes[nn].info = L"OLE1 native data of class " + Widen(ole.cls, CP_ACP) + L", " + std::to_wstring(ole.nativeSize) + L" bytes";
    const Bytes& nd = m_nodes[nn].data;
    if (Cfb::IsCfb(nd.data(), nd.size()) || ZipIsZip(nd.data(), nd.size())) {
        m_nodes[nn].info += Cfb::IsCfb(nd.data(), nd.size()) ? L" | nested OLE" : L" | nested ZIP";
        Bytes copy = nd; AddContainer(nn, copy, depth + 1);
    } else if (known == "Package") {
        Bytes withSize(m_nodes[object].data.begin() + ole.nativeOff - 4, m_nodes[object].data.begin() + ole.nativeOff + ole.nativeSize);
        std::wstring label, src; Bytes pl;
        if (ParseOle10Native(withSize, label, src, pl)) {
            int p = Add(nn, NK_PAYLOAD, label.empty() ? L"payload.bin" : label);
            m_nodes[p].hasData = true;
            m_nodes[p].info = L"Embedded file, " + std::to_wstring(pl.size()) + L" bytes, source: " + src;
            m_nodes[p].data = pl;
            AddContainer(p, pl, depth + 1);
        }
    } else if (equation) AddExploit(nn);
    return nn;
}

void Document::AddExploit(int node, bool scanCode) {
    EqnExploit e;
    const Bytes& d = m_nodes[node].data;
    if (!EqnFind(d.data(), d.size(), e) && !(scanCode && ShellFindEntry(d.data(), d.size(), e))) return;
    auto x = std::make_shared<ExploitInfo>();
    x->node = node; x->eq = e;
    EqnEmulate(d.data(), d.size(), e, x->run);
    int a = Add(node, NK_ASM, e.command.empty() ? L"Exploit code.asm" : L"Exploit command.txt");
    {
        const std::wstring& text = x->run.listing;
        int len = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
        m_nodes[a].data.resize(len);
        if (len) WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), (LPSTR)m_nodes[a].data.data(), len, nullptr, nullptr);
    }
    m_nodes[a].hasData = true;
    m_nodes[a].text = x->run.listing;
    m_nodes[a].info = !e.font ? L"x86 code inside an Equation Editor object that is not a valid Equation stream - followed in an emulator, nothing was run" : e.command.empty() ? L"x86 code hidden in an Equation Editor font name (" + e.cve + L") - followed in an emulator, nothing was run"
                                        : L"Command line hidden in an Equation Editor font name (" + e.cve + L"), run through WinExec";
    x->asmNode = a;
    if (x->run.decrypted) {
        int dn = Add(node, NK_STREAM, L"Decrypted data.bin");
        m_nodes[dn].hasData = true;
        m_nodes[dn].data = x->run.image;
        m_nodes[dn].info = L"The native data after the exploit code decrypted " + std::to_wstring(x->run.decrypted) + L" bytes of itself (in the emulator)";
        x->decryptedNode = dn;
    }
    m_exploits.push_back(x);
}

// ------------------------------------------------------------------ view detection
// ------------------------------------------------------------------ Word document variables
static bool B64Decode(const std::wstring& s, Bytes& out) {
    out.clear();
    unsigned acc = 0; int bits = 0; size_t n = 0;
    for (wchar_t c : s) {
        int v;
        if (c >= L'A' && c <= L'Z') v = c - L'A'; else if (c >= L'a' && c <= L'z') v = c - L'a' + 26;
        else if (c >= L'0' && c <= L'9') v = c - L'0' + 52; else if (c == L'+') v = 62; else if (c == L'/') v = 63;
        else if (c == L'=' || c == L' ' || c == L'\r' || c == L'\n' || c == L'\t') continue;
        else return false;
        acc = (acc << 6) | v; bits += 6; n++;
        if (bits >= 8) { bits -= 8; out.push_back((uint8_t)(acc >> bits)); acc &= (1u << bits) - 1; }
    }
    return n >= 8;
}

static std::string ToUtf8(const std::wstring& s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string r(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &r[0], n, nullptr, nullptr);
    return r;
}

// .doc: FibRgFcLcb97.fcStwUser -> an STTB of names (extra data 4 bytes each) followed by the values (length + UTF-16 text).
static bool ParseStwUser(const Bytes& d, std::vector<Document::DocVar>& out) {
    size_t p = 0, n = d.size();
    auto u16 = [&](size_t o) { return (size_t)(d[o] | d[o + 1] << 8); };
    if (n < 6 || u16(0) != 0xFFFF) return false;
    size_t cdata = u16(2), cbx = u16(4);
    if (!cdata || cdata > 200000 || cbx > 16) return false;
    p = 6;
    std::vector<std::wstring> names;
    for (size_t i = 0; i < cdata; i++) {
        if (p + 2 > n) return false;
        size_t cch = u16(p); p += 2;
        if (p + cch * 2 + cbx > n) return false;
        names.emplace_back((const wchar_t*)&d[p], cch);
        p += cch * 2 + cbx;
    }
    std::vector<std::wstring> vals;
    for (size_t i = 0; i < cdata; i++) {
        if (p + 2 > n) return false;
        size_t cch = u16(p); p += 2;
        if (p + cch * 2 > n) return false;
        vals.emplace_back((const wchar_t*)&d[p], cch);
        p += cch * 2;
    }
    for (size_t i = 0; i < cdata; i++) out.push_back({ names[i], vals[i] });
    return true;
}

static std::wstring XmlUnescape(std::wstring s) {
    static const wchar_t* from[] = { L"&lt;", L"&gt;", L"&quot;", L"&apos;", L"&amp;" };
    static const wchar_t* to[] = { L"<", L">", L"\"", L"'", L"&" };
    for (int k = 0; k < 5; k++)
        for (size_t p = s.find(from[k]); p != std::wstring::npos; p = s.find(from[k], p + 1)) { s.replace(p, wcslen(from[k]), to[k]); }
    return s;
}

void Document::AddDocVars(int root, const Bytes& file) {
    m_docVars.clear();
    if (Cfb::IsCfb(file.data(), file.size())) {
        int wd = -1, t0 = -1, t1 = -1;
        for (int c : m_nodes[root].children) {
            if (m_nodes[c].name == L"WordDocument") wd = c;
            else if (m_nodes[c].name == L"0Table") t0 = c;
            else if (m_nodes[c].name == L"1Table") t1 = c;
        }
        if (wd < 0 || (t0 < 0 && t1 < 0) || m_nodes[wd].data.size() < 0x200) return;
        const Bytes& w = m_nodes[wd].data;
        auto u16 = [&](size_t o) { return (size_t)(w[o] | w[o + 1] << 8); };
        auto u32 = [&](size_t o) { return (size_t)(w[o] | w[o + 1] << 8 | w[o + 2] << 16 | (size_t)w[o + 3] << 24); };
        if (u16(0) != 0xA5EC) return;
        int tn = (u16(0xA) & 0x200) ? t1 : t0;
        if (tn < 0 || !m_nodes[tn].hasData) return;
        const Bytes& tb = m_nodes[tn].data;
        size_t p = 32;
        if (p + 2 > w.size()) return;
        p += 2 + u16(p) * 2;
        if (p + 2 > w.size()) return;
        p += 2 + u16(p) * 4;
        if (p + 2 > w.size()) return;
        size_t cb = u16(p); p += 2;
        for (size_t idx : { (size_t)60, (size_t)61, (size_t)59 }) {          // StwUser (position differs between documents of this layout)
            if (idx >= cb || p + 8 * idx + 8 > w.size()) continue;
            size_t fc = u32(p + 8 * idx), lcb = u32(p + 8 * idx + 4);
            if (!lcb || fc > tb.size() || lcb > tb.size() - fc) continue;
            Bytes d(tb.begin() + fc, tb.begin() + fc + lcb);
            std::vector<DocVar> v;
            if (ParseStwUser(d, v)) { m_docVars = v; break; }
        }
    } else if (ZipIsZip(file.data(), file.size())) {
        for (size_t i = 0; i < m_nodes.size(); i++) {
            const Node& n = m_nodes[i];
            if (n.kind != NK_PART || n.name != L"settings.xml" || !n.hasData) continue;
            std::wstring x = Widen(std::string(n.data.begin(), n.data.end()), CP_UTF8);
            for (size_t p = x.find(L"docVar "); p != std::wstring::npos; p = x.find(L"docVar ", p + 1)) {
                size_t e = x.find(L'>', p);
                if (e == std::wstring::npos) break;
                std::wstring el = x.substr(p, e - p);
                auto attr = [&](const wchar_t* nm) {
                    size_t q = el.find(std::wstring(nm) + L"=");
                    if (q == std::wstring::npos) return std::wstring();
                    q += wcslen(nm) + 1;
                    if (q >= el.size() || (el[q] != L'"' && el[q] != L'\'')) return std::wstring();
                    size_t z = el.find(el[q], q + 1);
                    return z == std::wstring::npos ? std::wstring() : XmlUnescape(el.substr(q + 1, z - q - 1));
                };
                std::wstring nm = attr(L"w:name"), val = attr(L"w:val");
                if (nm.empty()) nm = attr(L"name");
                if (val.empty()) val = attr(L"val");
                if (!nm.empty()) m_docVars.push_back({ nm, val });
            }
            break;
        }
    }
    if (m_docVars.empty()) return;
    // listing: runs of long numbered variables (chunk0, chunk1, ...) are summarised
    std::wstring s;
    size_t total = 0;
    for (auto& v : m_docVars) total += v.value.size();
    s += L"' " + std::to_wstring(m_docVars.size()) + L" document variables, " + std::to_wstring(total) + L" characters. Macros read them with ThisDocument.Variables(\"name\").\r\n\r\n";
    auto prefix = [](const std::wstring& nm) { size_t e = nm.size(); while (e > 0 && iswdigit(nm[e - 1])) e--; return nm.substr(0, e); };
    for (size_t i = 0; i < m_docVars.size();) {
        std::wstring pf = prefix(m_docVars[i].name);
        size_t j = i; size_t chars = 0;
        while (j < m_docVars.size() && pf != m_docVars[j].name && prefix(m_docVars[j].name) == pf && m_docVars[j].value.size() > 64) { chars += m_docVars[j].value.size(); j++; }
        if (j - i >= 4) {
            long lo = 0x7FFFFFFF, hi = -1;
            for (size_t k = i; k < j; k++) { long v = wcstol(m_docVars[k].name.c_str() + pf.size(), nullptr, 10); if (v < lo) lo = v; if (v > hi) hi = v; }
            s += pf + L"* = " + std::to_wstring(j - i) + L" variables (" + pf + std::to_wstring(lo) + L" ... " + pf + std::to_wstring(hi) + L"), " + std::to_wstring(chars) + L" characters of data\r\n";
            s += L"    first value: " + m_docVars[i].value.substr(0, 80) + L"...\r\n";
            i = j;
            continue;
        }
        const std::wstring& v = m_docVars[i].value;
        s += m_docVars[i].name + L" = " + (v.size() > 300 ? v.substr(0, 300) + L"... (" + std::to_wstring(v.size()) + L" characters)" : v) + L"\r\n";
        i++;
    }
    int n = Add(root, NK_VARS, L"Document variables");
    m_nodes[n].hasData = true;
    std::string u = ToUtf8(s);
    m_nodes[n].data.assign({ 0xEF, 0xBB, 0xBF });
    m_nodes[n].data.insert(m_nodes[n].data.end(), u.begin(), u.end());
    m_nodes[n].info = std::to_wstring(m_docVars.size()) + L" Word document variables, " + std::to_wstring(total) + L" characters";
}

// A macro that joins numbered variables, Base64-decodes them and (optionally) XORs with a key variable: rebuild the file it writes.
void Document::DecodeVarDrops() {
    m_varDrops.clear();
    if (m_docVars.size() < 2) return;
    int vars = -1;
    for (size_t i = 0; i < m_nodes.size(); i++) if (m_nodes[i].kind == NK_VARS) vars = (int)i;
    std::wstring mac; int module = -1;
    for (size_t i = 0; i < m_nodes.size(); i++) {
        if (m_nodes[i].kind != NK_VBA) continue;
        std::wstring l = m_nodes[i].text;
        for (auto& c : l) c = (wchar_t)towlower(c);
        if (l.find(L"variables(") == std::wstring::npos) continue;
        if (module < 0) module = (int)i;
        mac += l + L"\n";
    }
    if (module < 0 || vars < 0) return;
    bool hasXor = mac.find(L" xor ") != std::wstring::npos;
    // names the macro reads by literal: Variables("enckey")
    std::vector<std::wstring> refs;
    for (size_t p = mac.find(L"variables(\""); p != std::wstring::npos; p = mac.find(L"variables(\"", p + 1)) {
        size_t s = p + 11, e = mac.find(L'"', s);
        if (e != std::wstring::npos) refs.push_back(mac.substr(s, e - s));
    }
    auto lower = [](std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; };
    auto prefixOf = [](const std::wstring& nm, long& num) {
        size_t e = nm.size(); while (e > 0 && iswdigit(nm[e - 1])) e--;
        if (e == nm.size() || nm.size() - e > 9) return std::wstring(L"\x01");
        num = wcstol(nm.c_str() + e, nullptr, 10);
        return nm.substr(0, e);
    };
    std::map<std::wstring, std::vector<std::pair<long, size_t>>> groups;
    for (size_t i = 0; i < m_docVars.size(); i++) {
        long num; std::wstring pf = prefixOf(m_docVars[i].name, num);
        if (pf != L"\x01" && !pf.empty()) groups[pf].push_back({ num, i });
    }
    std::wstring bestPf; size_t bestChars = 0;
    for (auto& g : groups) {
        if (g.second.size() < 2 || mac.find(L"\"" + lower(g.first) + L"\"") == std::wstring::npos) continue;
        size_t c = 0; for (auto& e : g.second) c += m_docVars[e.second].value.size();
        if (c > bestChars) { bestChars = c; bestPf = g.first; }
    }
    if (bestPf.empty()) return;
    auto& grp = groups[bestPf];
    std::sort(grp.begin(), grp.end());
    std::wstring joined;
    for (auto& e : grp) joined += m_docVars[e.second].value;
    auto plausible = [](const Bytes& b) {
        if (b.size() < 16) return false;
        if (b[0] == 'M' && b[1] == 'Z') return true;
        if (!memcmp(b.data(), "PK\x03\x04", 4) || !memcmp(b.data(), "{\\rt", 4) || !memcmp(b.data(), "%PDF", 4) || !memcmp(b.data(), "\xD0\xCF\x11\xE0", 4)) return true;
        size_t lim = b.size() < 4096 ? b.size() : 4096, pr = 0;
        for (size_t k = 0; k < lim; k++) if ((b[k] >= 32 && b[k] < 127) || b[k] == '\r' || b[k] == '\n' || b[k] == '\t') pr++;
        return pr * 100 >= lim * 92;
    };
    auto isName = [&](const std::wstring& nm) { for (auto& e : grp) if (m_docVars[e.second].name == nm) return true; return false; };
    Bytes raw; bool isB64 = B64Decode(joined, raw);
    Bytes best; std::wstring keyName, key; bool usedXor = false, usedB64 = false;
    for (int pass = 0; pass < 2 && best.empty(); pass++) {
        Bytes base;
        if (pass == 0 && isB64) { base = raw; usedB64 = true; }
        else if (pass == 1) { std::string u = ToUtf8(joined); base.assign(u.begin(), u.end()); usedB64 = false; }
        else continue;
        if (hasXor) {
            for (auto& rn : refs) {
                if (isName(rn)) continue;
                for (auto& v : m_docVars) {
                    if (_wcsicmp(v.name.c_str(), rn.c_str()) || v.value.empty() || v.value.size() > 256) continue;
                    std::string k = ToUtf8(v.value);
                    Bytes x(base.size());
                    size_t lim = base.size() < 8192 ? base.size() : 8192;
                    Bytes head(lim);
                    for (size_t i = 0; i < lim; i++) head[i] = base[i] ^ (uint8_t)k[i % k.size()];
                    if (!plausible(head)) continue;
                    for (size_t i = 0; i < base.size(); i++) x[i] = base[i] ^ (uint8_t)k[i % k.size()];
                    best.swap(x); keyName = v.name; key = v.value; usedXor = true;
                    break;
                }
                if (!best.empty()) break;
            }
        }
        if (best.empty() && plausible(base)) { best = base; }
    }
    if (best.empty()) return;
    std::wstring fname = L"payload.bin";
    for (auto& rn : refs) {
        if (isName(rn)) continue;
        for (auto& v : m_docVars) {
            if (_wcsicmp(v.name.c_str(), rn.c_str()) || v.value.empty() || v.value.size() > 64) continue;
            size_t dot = v.value.find_last_of(L'.');
            if (dot != std::wstring::npos && v.value.size() - dot >= 3 && v.value.size() - dot <= 5 && v.value.find_first_of(L"\\/:*?\"<>|") == std::wstring::npos) fname = v.value;
        }
    }
    VarDrop d;
    d.varsNode = vars; d.moduleNode = module; d.prefix = bestPf; d.chunks = (int)grp.size(); d.chars = bestChars;
    d.base64 = usedB64; d.xorKey = usedXor; d.keyName = keyName; d.key = key; d.fileName = fname;
    int pn = Add(vars, NK_PAYLOAD, fname);
    m_nodes[pn].hasData = true;
    m_nodes[pn].info = L"Rebuilt from " + std::to_wstring(grp.size()) + L" document variables (" + bestPf + L"*)" + (usedB64 ? L", Base64-decoded" : L"") +
                       (usedXor ? L", XOR key " + keyName : L"") + L" - " + std::to_wstring(best.size()) + L" bytes, nothing was run";
    m_nodes[pn].data = best;
    d.payloadNode = pn;
    Bytes copy = best;
    AddContainer(pn, copy, 1);
    m_varDrops.push_back(d);
}

ViewHint Document::Detect(const Node& n) {
    if (n.kind == NK_VBA || n.kind == NK_XLM) return VH_VBA;
    if (n.kind == NK_ASM || n.kind == NK_VARS) return VH_TEXT;
    const Bytes& d = n.data;
    if (d.empty()) return VH_TEXT;
    size_t lim = d.size() < 4096 ? d.size() : 4096, i = 0;
    if (lim >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) i = 3;
    while (i < lim && (d[i] == ' ' || d[i] == '\r' || d[i] == '\n' || d[i] == '\t')) i++;
    if (i < lim && d[i] == '<') return VH_XML;
    size_t printable = 0;
    for (size_t k = 0; k < lim; k++) {
        uint8_t c = d[k];
        if ((c >= 32 && c < 127) || c == '\r' || c == '\n' || c == '\t' || c >= 0x80) printable++;
    }
    return printable * 100 >= lim * 97 ? VH_TEXT : VH_HEX;
}

std::wstring Document::VbaRole(const Node& n) {
    if (n.kind != NK_VBA) return L"";
    size_t p = n.text.find(L"Attribute VB_Base");
    if (p == std::wstring::npos) {
        if (n.text.find(L"VB_PredeclaredId = False") != std::wstring::npos && n.text.find(L"VB_Exposed") != std::wstring::npos) return L"Class";
        return L"";
    }
    size_t q = n.text.find(L'"', p), e = q == std::wstring::npos ? q : n.text.find(L'"', q + 1);
    if (e == std::wstring::npos) return L"";
    std::wstring b = n.text.substr(q + 1, e - q - 1);
    for (auto& c : b) c = (wchar_t)towupper(c);
    if (b.find(L"THISDOCUMENT") != std::wstring::npos) return L"ThisDocument";
    if (b.find(L"{00020819") != std::wstring::npos) return L"ThisWorkbook";
    if (b.find(L"{00020820") != std::wstring::npos) return L"Sheet";
    if (b.find(L"{C62A69F0") != std::wstring::npos) return L"UserForm";
    if (b.find(L"{00020906") != std::wstring::npos) return L"ThisDocument";
    return L"Class";
}

// ------------------------------------------------------------------ Excel 97-2003 workbook
void Document::AddWorkbook(int node) {
    auto book = std::make_shared<XlmBook>();
    XlmParse(m_nodes[node].data, *book);
    int bi = (int)m_books.size();
    m_books.push_back(book);
    m_nodes[node].xlmBook = bi;
    std::wstring info = L" | Excel workbook (BIFF8): " + std::to_wstring(book->sheets.size()) + L" sheet(s)";
    if (int m = book->MacroSheets()) info += L", " + std::to_wstring(m) + L" Excel 4.0 macro sheet(s)";
    if (book->encrypted) info += L", encrypted: " + book->encryption;
    m_nodes[node].info += info;
    if (book->decrypted) {
        int d = Add(node, NK_STREAM, L"Workbook (decrypted)");
        m_nodes[d].hasData = true;
        m_nodes[d].data = book->plain;
        m_nodes[d].xlmBook = bi;
        m_nodes[d].info = L"Workbook stream decrypted with " + book->encryption;
    }
    for (size_t s = 0; s < book->sheets.size(); s++) {
        if (book->sheets[s].type != 1) continue;
        std::wstring text = XlmListing(*book, (int)s);
        int n = Add(node, NK_XLM, book->sheets[s].name + L".xlm");
        Node& x = m_nodes[n];
        x.xlmBook = bi; x.xlmSheet = (int)s;
        x.text = text;
        int len = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
        x.data.resize(len);
        if (len) WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), (LPSTR)x.data.data(), len, nullptr, nullptr);
        x.hasData = true;
        x.info = L"Excel 4.0 macro sheet \"" + book->sheets[s].name + L"\", " + XlmVisibility(book->sheets[s].vis) + L", " +
                 std::to_wstring(book->sheets[s].formulas) + L" formula(s) - decoded from the Workbook stream";
    }
}
