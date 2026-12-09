// doc.cpp - builds the node tree for OLE / OOXML / RTF documents
#include <windows.h>
#include "doc.h"
#include "zip.h"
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
    case NK_VBA: return L"vba"; case NK_OBJECT: return L"object";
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
    m_nodes.clear(); m_file = file; m_format.clear();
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
    if (nm == L"[1]Ole10Native") {
        std::wstring label, src; Bytes pl;
        if (ParseOle10Native(m_nodes[node].data, label, src, pl)) {
            int p = Add(node, NK_PAYLOAD, label.empty() ? L"payload.bin" : label);
            m_nodes[p].hasData = true;
            m_nodes[p].info = L"Embedded file, " + std::to_wstring(pl.size()) + L" bytes, source: " + src;
            m_nodes[p].data = pl;
            AddContainer(p, pl, depth + 1);
        }
        return;
    }
    const Bytes& d = m_nodes[node].data;
    if (Cfb::IsCfb(d.data(), d.size()) || ZipIsZip(d.data(), d.size())) {
        m_nodes[node].info += Cfb::IsCfb(d.data(), d.size()) ? L" | nested OLE" : L" | nested ZIP";
        Bytes copy = d;   // AddContainer may grow m_nodes
        AddContainer(node, copy, depth + 1);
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
    const char* key = "\\objdata";
    size_t kl = strlen(key), idx = 0;
    for (size_t p = 0; p + kl < data.size(); p++) {
        if (memcmp(&data[p], key, kl)) continue;
        size_t q = p + kl;
        Bytes obj;
        int hi = -1, level = 0;
        for (; q < data.size(); q++) {
            uint8_t c = data[q];
            if (c == '{') level++;
            else if (c == '}') { if (level-- == 0) break; }
            else if (c == '\\') { while (q + 1 < data.size() && isalpha(data[q + 1])) q++; }   // skip control words
            else { int v = HexVal(c); if (v < 0) continue; if (hi < 0) hi = v; else { obj.push_back((uint8_t)(hi << 4 | v)); hi = -1; } }
        }
        int n = Add(parent, NK_OBJECT, L"objdata #" + std::to_wstring(++idx));
        m_nodes[n].hasData = true;
        m_nodes[n].info = L"RTF \\objdata, " + std::to_wstring(obj.size()) + L" bytes (OLE1 native)";
        // OLE1 header: version, format, class name ... then data size + data
        if (obj.size() > 12) {
            uint32_t cl = U32(&obj[8]);
            if (cl < 256 && 12 + cl <= obj.size())
                m_nodes[n].info += L", class " + Widen(std::string((const char*)&obj[12], cl ? cl - 1 : 0), CP_ACP);
        }
        m_nodes[n].data.swap(obj);
        // Search for an embedded compound file / zip in the decoded object.
        const Bytes& o = m_nodes[n].data;
        for (size_t s = 0; s + 8 < o.size(); s++) {
            if (Cfb::IsCfb(&o[s], o.size() - s) || (ZipIsZip(&o[s], o.size() - s) && s > 0)) {
                int e = Add(n, NK_PAYLOAD, Cfb::IsCfb(&o[s], o.size() - s) ? L"embedded.ole" : L"embedded.zip");
                m_nodes[e].hasData = true;
                m_nodes[e].data.assign(m_nodes[n].data.begin() + s, m_nodes[n].data.end());
                m_nodes[e].info = L"Embedded container at offset " + std::to_wstring(s);
                Bytes copy = m_nodes[e].data;
                AddContainer(e, copy, depth + 1);
                break;
            }
        }
        p = q;
    }
}

// ------------------------------------------------------------------ view detection
ViewHint Document::Detect(const Node& n) {
    if (n.kind == NK_VBA) return VH_VBA;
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
