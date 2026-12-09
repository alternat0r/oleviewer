// cfb.cpp - Compound File Binary reader
#include "cfb.h"
#include <cstring>

static const uint8_t kSig[8] = { 0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1 };
static const uint32_t ENDOFCHAIN = 0xFFFFFFFE, FREESECT = 0xFFFFFFFF, NOSTREAM = 0xFFFFFFFF;

static inline uint16_t U16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
static inline uint64_t U64(const uint8_t* p) { return U32(p) | ((uint64_t)U32(p + 4) << 32); }

bool Cfb::IsCfb(const uint8_t* p, size_t n) { return n >= 512 && memcmp(p, kSig, 8) == 0; }

const uint8_t* Cfb::Sector(uint32_t sid) const {
    uint64_t off = ((uint64_t)sid + 1) << m_shift;
    if (off + ((uint64_t)1 << m_shift) > m_file->size()) {
        // Allow a truncated final sector: caller copies only what exists.
        if (off >= m_file->size()) return nullptr;
    }
    return m_file->data() + off;
}

bool Cfb::ReadChain(uint32_t sid, Bytes& out, uint64_t maxBytes) const {
    out.clear();
    const uint32_t ss = 1u << m_shift;
    size_t guard = m_fat.size() + 1;
    while (sid != ENDOFCHAIN && sid != FREESECT) {
        if (sid >= m_fat.size() || guard-- == 0) return false;   // bad pointer / loop
        const uint8_t* s = Sector(sid);
        if (!s) return false;
        uint64_t off = ((uint64_t)sid + 1) << m_shift;
        size_t avail = (size_t)((m_file->size() - off) < ss ? (m_file->size() - off) : ss);
        out.insert(out.end(), s, s + avail);
        if (out.size() >= maxBytes) break;
        sid = m_fat[sid];
    }
    if (out.size() > maxBytes) out.resize((size_t)maxBytes);
    return true;
}

bool Cfb::ReadMiniChain(uint32_t sid, uint64_t size, Bytes& out) const {
    out.clear();
    const uint32_t ms = 1u << m_miniShift;
    size_t guard = m_miniFat.size() + 1;
    while (sid != ENDOFCHAIN && sid != FREESECT && out.size() < size) {
        if (sid >= m_miniFat.size() || guard-- == 0) return false;
        uint64_t off = (uint64_t)sid * ms;
        if (off >= m_miniStream.size()) return false;
        size_t n = (size_t)((m_miniStream.size() - off) < ms ? (m_miniStream.size() - off) : ms);
        out.insert(out.end(), m_miniStream.begin() + (size_t)off, m_miniStream.begin() + (size_t)off + n);
        sid = m_miniFat[sid];
    }
    if (out.size() > size) out.resize((size_t)size);
    return true;
}

bool Cfb::Open(const Bytes& f, std::wstring& err) {
    m_file = &f;
    m_fat.clear(); m_miniFat.clear(); m_dir.clear(); m_miniStream.clear(); m_dirRaw.clear();
    if (!IsCfb(f.data(), f.size())) { err = L"Not an OLE compound file"; return false; }
    const uint8_t* h = f.data();
    m_major = U16(h + 0x1A);
    m_shift = U16(h + 0x1E);
    m_miniShift = U16(h + 0x20);
    if (m_shift != 9 && m_shift != 12) { err = L"Unsupported sector size"; return false; }
    if (m_miniShift != 6) m_miniShift = 6;
    uint32_t numFat = U32(h + 0x2C), firstDir = U32(h + 0x30);
    m_miniCutoff = U32(h + 0x38);
    if (m_miniCutoff == 0) m_miniCutoff = 4096;
    uint32_t firstMiniFat = U32(h + 0x3C), numMiniFat = U32(h + 0x40);
    uint32_t difatSid = U32(h + 0x44), numDifat = U32(h + 0x48);
    const uint32_t ss = 1u << m_shift, perSector = ss / 4;
    const uint64_t maxSectors = f.size() / ss + 1;

    // Collect FAT sector ids from header DIFAT + DIFAT chain.
    std::vector<uint32_t> fatSids;
    for (int i = 0; i < 109; i++) {
        uint32_t s = U32(h + 0x4C + i * 4);
        if (s == FREESECT || s == ENDOFCHAIN) break;
        fatSids.push_back(s);
    }
    for (uint32_t k = 0; k < numDifat && difatSid != ENDOFCHAIN && difatSid != FREESECT && k < maxSectors; k++) {
        const uint8_t* d = Sector(difatSid);
        if (!d || ((uint64_t)difatSid + 2) << m_shift > f.size()) break;
        for (uint32_t i = 0; i + 1 < perSector; i++) {
            uint32_t s = U32(d + i * 4);
            if (s != FREESECT && s != ENDOFCHAIN) fatSids.push_back(s);
        }
        difatSid = U32(d + (perSector - 1) * 4);
    }
    if (numFat && fatSids.size() > numFat) fatSids.resize(numFat);

    for (uint32_t s : fatSids) {
        const uint8_t* d = Sector(s);
        if (!d || ((uint64_t)s + 2) << m_shift > f.size()) { err = L"FAT sector out of range"; continue; }
        for (uint32_t i = 0; i < perSector; i++) m_fat.push_back(U32(d + i * 4));
    }
    if (m_fat.empty()) { err = L"Empty FAT"; return false; }

    // Directory.
    Bytes dir;
    if (!ReadChain(firstDir, dir, (uint64_t)f.size()) || dir.size() < 128) { err = L"Cannot read directory"; return false; }
    for (size_t o = 0; o + 128 <= dir.size(); o += 128) {
        const uint8_t* e = dir.data() + o;
        CfbEntry ce;
        uint16_t nlen = U16(e + 0x40);
        if (nlen > 64) nlen = 64;
        for (int i = 0; i + 1 < nlen; i += 2) {
            wchar_t c = (wchar_t)U16(e + i);
            if (!c) break;
            ce.name += c;
        }
        ce.type = e[0x42];
        ce.left = U32(e + 0x44); ce.right = U32(e + 0x48); ce.child = U32(e + 0x4C);
        memcpy(ce.clsid, e + 0x50, 16);
        ce.ctime = U64(e + 0x64); ce.mtime = U64(e + 0x6C);
        ce.start = U32(e + 0x74);
        ce.size = (m_major == 3) ? U32(e + 0x78) : U64(e + 0x78);
        m_dir.push_back(ce);
    }
    if (m_dir.empty() || m_dir[0].type != 5) { err = L"Missing root entry"; return false; }
    m_dirRaw.assign(dir.begin(), dir.begin() + m_dir.size() * 128);

    // Mini FAT + mini stream (held by root entry).
    if (numMiniFat && firstMiniFat != ENDOFCHAIN) {
        Bytes mf;
        if (ReadChain(firstMiniFat, mf, (uint64_t)numMiniFat * ss))
            for (size_t i = 0; i + 4 <= mf.size(); i += 4) m_miniFat.push_back(U32(mf.data() + i));
    }
    ReadChain(m_dir[0].start, m_miniStream, m_dir[0].size ? m_dir[0].size : (uint64_t)f.size());
    return true;
}

bool Cfb::ReadStream(uint32_t id, Bytes& out) const {
    out.clear();
    if (id >= m_dir.size()) return false;
    const CfbEntry& e = m_dir[id];
    if (e.type != 2) return false;
    uint64_t size = e.size;
    if (size > m_file->size() * 2 + 0x100000) size = m_file->size();   // sanity cap for corrupted sizes
    if (size == 0) return true;
    if (size < m_miniCutoff) return ReadMiniChain(e.start, size, out);
    return ReadChain(e.start, out, size);
}

std::vector<uint32_t> Cfb::Children(uint32_t id) const {
    std::vector<uint32_t> res;
    if (id >= m_dir.size()) return res;
    // Iterative in-order traversal with a visited guard against cycles.
    std::vector<uint8_t> seen(m_dir.size(), 0);
    std::vector<uint32_t> stack;
    uint32_t cur = m_dir[id].child;
    while ((cur != NOSTREAM && cur < m_dir.size() && !seen[cur]) || !stack.empty()) {
        while (cur != NOSTREAM && cur < m_dir.size() && !seen[cur]) {
            seen[cur] = 1;
            stack.push_back(cur);
            cur = m_dir[cur].left;
        }
        if (stack.empty()) break;
        cur = stack.back(); stack.pop_back();
        if (m_dir[cur].type == 1 || m_dir[cur].type == 2) res.push_back(cur);
        cur = m_dir[cur].right;
    }
    return res;
}

// ---------------------------------------------------------------- writer
static void W32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

bool Cfb::Rewrite(const std::vector<std::pair<uint32_t, Bytes>>& replace, Bytes& out, std::wstring& err) const {
    const uint32_t SS = 512, MS = 64, CUT = 4096, FATSECT = 0xFFFFFFFD, DIFSECT = 0xFFFFFFFC;
    const size_t n = m_dir.size();
    std::vector<Bytes> data(n);
    for (size_t i = 0; i < n; i++) {
        if (m_dir[i].type != 2) continue;
        bool rep = false;
        for (auto& r : replace) if (r.first == i) { data[i] = r.second; rep = true; }
        if (!rep && !ReadStream((uint32_t)i, data[i])) { err = L"Cannot read stream '" + m_dir[i].name + L"'"; return false; }
        if (data[i].size() > 0x7FFFFFFF) { err = L"Stream too large"; return false; }
    }
    std::vector<uint32_t> start(n, ENDOFCHAIN);

    // Small streams go into the mini stream (64-byte mini sectors).
    Bytes mini;
    std::vector<uint32_t> miniFat;
    for (size_t i = 0; i < n; i++) {
        if (m_dir[i].type != 2 || data[i].empty() || data[i].size() >= CUT) continue;
        uint32_t first = (uint32_t)miniFat.size(), cnt = (uint32_t)((data[i].size() + MS - 1) / MS);
        for (uint32_t k = 0; k < cnt; k++) miniFat.push_back(k + 1 < cnt ? first + k + 1 : ENDOFCHAIN);
        mini.insert(mini.end(), data[i].begin(), data[i].end());
        mini.resize(miniFat.size() * MS, 0);
        start[i] = first;
    }

    std::vector<uint32_t> fat;
    Bytes body;                                       // all sectors after the header
    auto chain = [&](const uint8_t* p, size_t len) -> uint32_t {
        if (!len) return ENDOFCHAIN;
        uint32_t first = (uint32_t)fat.size(), cnt = (uint32_t)((len + SS - 1) / SS);
        for (uint32_t k = 0; k < cnt; k++) fat.push_back(k + 1 < cnt ? first + k + 1 : ENDOFCHAIN);
        body.insert(body.end(), p, p + len);
        body.resize((size_t)fat.size() * SS, 0);
        return first;
    };
    for (size_t i = 0; i < n; i++)
        if (m_dir[i].type == 2 && data[i].size() >= CUT) start[i] = chain(data[i].data(), data[i].size());
    uint32_t miniStart = chain(mini.data(), mini.size());
    Bytes mf(((miniFat.size() * 4 + SS - 1) / SS) * SS, 0xFF);
    for (size_t k = 0; k < miniFat.size(); k++) W32(&mf[k * 4], miniFat[k]);
    uint32_t miniFatStart = chain(mf.data(), mf.size()), miniFatCount = (uint32_t)(mf.size() / SS);

    // Directory: original entries, new locations. Padded to whole sectors with empty entries.
    Bytes dir = m_dirRaw;
    while (dir.size() % SS) {
        size_t o = dir.size();
        dir.resize(o + 128, 0);
        W32(&dir[o + 0x44], NOSTREAM); W32(&dir[o + 0x48], NOSTREAM); W32(&dir[o + 0x4C], NOSTREAM);
    }
    for (size_t i = 0; i < n; i++) {
        uint8_t* e = &dir[i * 128];
        uint32_t st = 0, sz = 0;
        if (i == 0) { st = miniStart; sz = (uint32_t)mini.size(); }
        else if (m_dir[i].type == 2) { st = start[i]; sz = (uint32_t)data[i].size(); }
        if (i == 0 || m_dir[i].type == 2) W32(e + 0x74, st);
        else W32(e + 0x74, 0);
        W32(e + 0x78, sz); W32(e + 0x7C, 0);          // v3: high dword of the size is zero
    }
    uint32_t dirStart = chain(dir.data(), dir.size());

    // FAT (and DIFAT when more than 109 FAT sectors are needed).
    size_t D = fat.size(), F = 0, X = 0;
    for (;;) {
        X = F > 109 ? (F - 109 + 126) / 127 : 0;
        size_t need = (D + F + X + 127) / 128;
        if (need <= F) break;
        F = need;
    }
    for (size_t k = 0; k < F; k++) fat.push_back(FATSECT);
    for (size_t k = 0; k < X; k++) fat.push_back(DIFSECT);
    fat.resize(F * 128, FREESECT);

    out.assign(SS, 0);
    uint8_t* h = out.data();
    memcpy(h, kSig, 8);
    h[0x18] = 0x3E; h[0x1A] = 3; h[0x1C] = 0xFE; h[0x1D] = 0xFF; h[0x1E] = 9; h[0x20] = 6;
    W32(h + 0x2C, (uint32_t)F); W32(h + 0x30, dirStart); W32(h + 0x38, CUT);
    W32(h + 0x3C, miniFatCount ? miniFatStart : ENDOFCHAIN); W32(h + 0x40, miniFatCount);
    W32(h + 0x44, X ? (uint32_t)(D + F) : ENDOFCHAIN); W32(h + 0x48, (uint32_t)X);
    for (int i = 0; i < 109; i++) W32(h + 0x4C + i * 4, i < (int)F ? (uint32_t)(D + i) : FREESECT);
    out.insert(out.end(), body.begin(), body.end());
    size_t o = out.size();
    out.resize(o + F * SS);
    for (size_t k = 0; k < fat.size(); k++) W32(&out[o + k * 4], fat[k]);
    for (size_t x = 0; x < X; x++) {                 // DIFAT sectors: 127 FAT sector ids + next pointer
        Bytes s(SS, 0xFF);
        for (size_t k = 0; k < 127; k++) {
            size_t idx = 109 + x * 127 + k;
            if (idx < F) W32(&s[k * 4], (uint32_t)(D + idx));
        }
        W32(&s[127 * 4], x + 1 < X ? (uint32_t)(D + F + x + 1) : ENDOFCHAIN);
        out.insert(out.end(), s.begin(), s.end());
    }
    return true;
}
