// cfb.h - Minimal, defensive reader for the Compound File Binary format (OLE2 / MS-CFB)
#pragma once
#include <cstdint>
#include <string>
#include <vector>

typedef std::vector<uint8_t> Bytes;

struct CfbEntry {
    std::wstring name;
    uint8_t  type = 0;          // 0 empty, 1 storage, 2 stream, 5 root
    uint32_t left = 0xFFFFFFFF, right = 0xFFFFFFFF, child = 0xFFFFFFFF;
    uint32_t start = 0;
    uint64_t size = 0;
    uint8_t  clsid[16] = {};
    uint64_t ctime = 0, mtime = 0;
};

class Cfb {
public:
    static bool IsCfb(const uint8_t* p, size_t n);
    // Parses the container; returns false and sets err on fatal errors.
    bool Open(const Bytes& file, std::wstring& err);
    const std::vector<CfbEntry>& Entries() const { return m_dir; }
    // Reads the full content of a stream entry.
    bool ReadStream(uint32_t id, Bytes& out) const;
    // Children of a storage (in-order traversal of its red/black tree).
    std::vector<uint32_t> Children(uint32_t id) const;
    uint16_t MajorVersion() const { return m_major; }
    uint32_t SectorSize() const { return 1u << m_shift; }
    // Writes a fresh v3 compound file with this file's directory (names, tree, CLSIDs,
    // timestamps unchanged) and stream contents, replacing the streams listed in 'replace'.
    bool Rewrite(const std::vector<std::pair<uint32_t, Bytes>>& replace, Bytes& out, std::wstring& err) const;

private:
    bool ReadChain(uint32_t start, Bytes& out, uint64_t maxBytes) const;
    bool ReadMiniChain(uint32_t start, uint64_t size, Bytes& out) const;
    const uint8_t* Sector(uint32_t sid) const;

    const Bytes* m_file = nullptr;
    uint16_t m_major = 3, m_shift = 9, m_miniShift = 6;
    uint32_t m_miniCutoff = 4096;
    std::vector<uint32_t> m_fat, m_miniFat;
    std::vector<CfbEntry> m_dir;
    Bytes m_dirRaw;                     // raw 128-byte directory entries
    Bytes m_miniStream;
};
