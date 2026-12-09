// zip.cpp - ZIP central directory parsing + compact inflate
#include "zip.h"
#include <cstring>

static inline uint16_t U16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

bool ZipIsZip(const uint8_t* p, size_t n) { return n >= 4 && p[0] == 'P' && p[1] == 'K' && p[2] == 3 && p[3] == 4; }

bool ZipList(const Bytes& f, std::vector<ZipEntry>& out) {
    out.clear();
    size_t n = f.size();
    if (n < 22) return false;
    size_t lim = n > 0x10000 + 22 ? n - 0x10000 - 22 : 0;
    size_t eocd = (size_t)-1;
    for (size_t i = n - 22 + 1; i-- > lim;)
        if (U32(&f[i]) == 0x06054b50) { eocd = i; break; }
    if (eocd == (size_t)-1) return false;
    uint32_t count = U16(&f[eocd + 10]);
    uint32_t cdOff = U32(&f[eocd + 16]);
    size_t p = cdOff;
    for (uint32_t i = 0; i < count; i++) {
        if (p + 46 > n || U32(&f[p]) != 0x02014b50) break;
        ZipEntry e;
        e.flags = U16(&f[p + 8]);
        e.method = U16(&f[p + 10]);
        e.time = U16(&f[p + 12]);
        e.date = U16(&f[p + 14]);
        e.crc = U32(&f[p + 16]);
        e.csize = U32(&f[p + 20]);
        e.usize = U32(&f[p + 24]);
        uint16_t nl = U16(&f[p + 28]), xl = U16(&f[p + 30]), cl = U16(&f[p + 32]);
        e.localOffset = U32(&f[p + 42]);
        if (p + 46 + nl > n) break;
        e.name.assign((const char*)&f[p + 46], nl);
        out.push_back(e);
        p += 46 + nl + xl + cl;
    }
    return !out.empty();
}

bool ZipRead(const Bytes& f, const ZipEntry& e, Bytes& out) {
    out.clear();
    size_t p = e.localOffset;
    if (p + 30 > f.size() || U32(&f[p]) != 0x04034b50) return false;
    size_t data = p + 30 + U16(&f[p + 26]) + U16(&f[p + 28]);
    if (data > f.size()) return false;
    size_t avail = f.size() - data;
    size_t cs = e.csize < avail ? e.csize : avail;
    if (e.method == 0) { out.assign(f.begin() + data, f.begin() + data + cs); return true; }
    if (e.method == 8) return Inflate(&f[data], cs, out, e.usize);
    return false;
}

// ---------------------------------------------------------------- writer
uint32_t Crc32(const uint8_t* p, size_t n) {
    static uint32_t t[256];
    if (!t[1]) for (uint32_t i = 0; i < 256; i++) { uint32_t c = i; for (int k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >> 1) : c >> 1; t[i] = c; }
    uint32_t c = 0xFFFFFFFF;
    for (size_t i = 0; i < n; i++) c = t[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFF;
}

static void P16(Bytes& b, uint16_t v) { b.push_back((uint8_t)v); b.push_back((uint8_t)(v >> 8)); }
static void P32(Bytes& b, uint32_t v) { P16(b, (uint16_t)v); P16(b, (uint16_t)(v >> 16)); }

bool ZipRewrite(const Bytes& f, const std::vector<std::pair<std::string, Bytes>>& replace, Bytes& out, std::wstring& err) {
    std::vector<ZipEntry> ents;
    if (!ZipList(f, ents)) { err = L"Cannot read the ZIP directory"; return false; }
    Bytes cd;
    out.clear();
    for (auto& e : ents) {
        const Bytes* rep = nullptr;
        for (auto& r : replace) if (r.first == e.name) rep = &r.second;
        const uint8_t* data; size_t clen;
        ZipEntry n = e;
        if (rep) {
            data = rep->data(); clen = rep->size();
            n.method = 0; n.csize = n.usize = (uint32_t)clen; n.crc = Crc32(data, clen);
        } else {
            size_t p = e.localOffset;
            if (p + 30 > f.size() || U32(&f[p]) != 0x04034b50) { err = L"Corrupt ZIP entry: " + std::wstring(e.name.begin(), e.name.end()); return false; }
            size_t d = p + 30 + U16(&f[p + 26]) + U16(&f[p + 28]);
            if (d > f.size() || e.csize > f.size() - d) { err = L"Truncated ZIP entry"; return false; }
            data = &f[d]; clen = e.csize;
        }
        n.flags &= ~(uint16_t)8;                     // sizes are in the header: no data descriptor
        if (out.size() > 0xFFFFFFF0u) { err = L"Archive too large"; return false; }
        uint32_t off = (uint32_t)out.size();
        P32(out, 0x04034b50); P16(out, 20); P16(out, n.flags); P16(out, n.method); P16(out, n.time); P16(out, n.date);
        P32(out, n.crc); P32(out, n.csize); P32(out, n.usize); P16(out, (uint16_t)n.name.size()); P16(out, 0);
        out.insert(out.end(), n.name.begin(), n.name.end());
        out.insert(out.end(), data, data + clen);
        P32(cd, 0x02014b50); P16(cd, 20); P16(cd, 20); P16(cd, n.flags); P16(cd, n.method); P16(cd, n.time); P16(cd, n.date);
        P32(cd, n.crc); P32(cd, n.csize); P32(cd, n.usize); P16(cd, (uint16_t)n.name.size()); P16(cd, 0); P16(cd, 0);
        P16(cd, 0); P16(cd, 0); P32(cd, 0); P32(cd, off);
        cd.insert(cd.end(), n.name.begin(), n.name.end());
    }
    uint32_t cdOff = (uint32_t)out.size();
    out.insert(out.end(), cd.begin(), cd.end());
    P32(out, 0x06054b50); P16(out, 0); P16(out, 0); P16(out, (uint16_t)ents.size()); P16(out, (uint16_t)ents.size());
    P32(out, (uint32_t)cd.size()); P32(out, cdOff); P16(out, 0);
    return true;
}

// ---------------------------------------------------------------- inflate
namespace {
struct Huff { uint16_t count[16]; uint16_t sym[320]; };

struct BitIn {
    const uint8_t* s; size_t n, pos = 0; uint32_t buf = 0; int cnt = 0; bool err = false;
    int Bits(int need) {
        while (cnt < need) {
            if (pos >= n) { err = true; return 0; }
            buf |= (uint32_t)s[pos++] << cnt; cnt += 8;
        }
        int v = (int)(buf & ((1u << need) - 1));
        buf >>= need; cnt -= need;
        return v;
    }
};

bool Build(Huff& h, const uint8_t* len, int n) {
    uint16_t offs[16];
    memset(h.count, 0, sizeof(h.count));
    for (int i = 0; i < n; i++) h.count[len[i]]++;
    if (h.count[0] == n) return true;
    int left = 1;
    for (int i = 1; i < 16; i++) { left <<= 1; left -= h.count[i]; if (left < 0) return false; }
    offs[1] = 0;
    for (int i = 1; i < 15; i++) offs[i + 1] = offs[i] + h.count[i];
    for (int i = 0; i < n; i++) if (len[i]) h.sym[offs[len[i]]++] = (uint16_t)i;
    return true;
}

int Decode(BitIn& b, const Huff& h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len < 16; len++) {
        code |= b.Bits(1);
        if (b.err) return -1;
        int count = h.count[len];
        if (code - count < first) return h.sym[index + (code - first)];
        index += count; first += count; first <<= 1; code <<= 1;
    }
    return -1;
}

const uint16_t kLBase[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
const uint8_t  kLExt[29]  = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
const uint16_t kDBase[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
const uint8_t  kDExt[30]  = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };

bool Codes(BitIn& b, Bytes& out, const Huff& lc, const Huff& dc) {
    for (;;) {
        int sym = Decode(b, lc);
        if (sym < 0) return false;
        if (sym < 256) { out.push_back((uint8_t)sym); continue; }
        if (sym == 256) return true;
        sym -= 257;
        if (sym >= 29) return false;
        int len = kLBase[sym] + b.Bits(kLExt[sym]);
        int ds = Decode(b, dc);
        if (ds < 0 || ds >= 30) return false;
        size_t dist = kDBase[ds] + b.Bits(kDExt[ds]);
        if (b.err || dist > out.size()) return false;
        size_t from = out.size() - dist;
        for (int i = 0; i < len; i++) out.push_back(out[from + i]);
    }
}
} // namespace

bool Inflate(const uint8_t* src, size_t srcLen, Bytes& out, size_t sizeHint) {
    out.clear();
    if (sizeHint && sizeHint < 512u * 1024 * 1024) out.reserve(sizeHint);
    BitIn b; b.s = src; b.n = srcLen;
    static Huff fixL, fixD; static bool fixedReady = false;
    if (!fixedReady) {
        uint8_t l[288];
        int i = 0;
        for (; i < 144; i++) l[i] = 8;
        for (; i < 256; i++) l[i] = 9;
        for (; i < 280; i++) l[i] = 7;
        for (; i < 288; i++) l[i] = 8;
        Build(fixL, l, 288);
        for (i = 0; i < 30; i++) l[i] = 5;
        Build(fixD, l, 30);
        fixedReady = true;
    }
    int last;
    do {
        last = b.Bits(1);
        int type = b.Bits(2);
        if (b.err) return false;
        if (type == 0) {
            b.buf = 0; b.cnt = 0;
            if (b.pos + 4 > b.n) return false;
            uint16_t len = U16(src + b.pos), nlen = U16(src + b.pos + 2);
            b.pos += 4;
            if ((uint16_t)~nlen != len || b.pos + len > b.n) return false;
            out.insert(out.end(), src + b.pos, src + b.pos + len);
            b.pos += len;
        } else if (type == 1) {
            if (!Codes(b, out, fixL, fixD)) return false;
        } else if (type == 2) {
            static const uint8_t ord[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
            int nlen = b.Bits(5) + 257, ndist = b.Bits(5) + 1, ncode = b.Bits(4) + 4;
            if (b.err || nlen > 286 || ndist > 30) return false;
            uint8_t lens[320] = {};
            for (int i = 0; i < ncode; i++) lens[ord[i]] = (uint8_t)b.Bits(3);
            Huff lc, dc;
            if (!Build(lc, lens, 19)) return false;
            int idx = 0;
            while (idx < nlen + ndist) {
                int sym = Decode(b, lc);
                if (sym < 0) return false;
                if (sym < 16) { lens[idx++] = (uint8_t)sym; continue; }
                int rep, val = 0;
                if (sym == 16) { if (!idx) return false; val = lens[idx - 1]; rep = 3 + b.Bits(2); }
                else if (sym == 17) rep = 3 + b.Bits(3);
                else rep = 11 + b.Bits(7);
                if (b.err || idx + rep > nlen + ndist) return false;
                while (rep--) lens[idx++] = (uint8_t)val;
            }
            if (!Build(lc, lens, nlen) || !Build(dc, lens + nlen, ndist)) return false;
            if (!Codes(b, out, lc, dc)) return false;
        } else return false;
    } while (!last);
    return true;
}
