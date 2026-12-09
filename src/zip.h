// zip.h - Minimal ZIP reader (stored + deflate) for OOXML packages
#pragma once
#include "cfb.h"

struct ZipEntry {
    std::string name;           // UTF-8 path inside the archive
    uint16_t method = 0;
    uint16_t flags = 0, time = 0, date = 0;
    uint32_t crc = 0, csize = 0, usize = 0, localOffset = 0;
};

bool ZipIsZip(const uint8_t* p, size_t n);
bool ZipList(const Bytes& file, std::vector<ZipEntry>& out);
bool ZipRead(const Bytes& file, const ZipEntry& e, Bytes& out);
// Raw DEFLATE decoder (RFC 1951). Returns false on corrupt input.
bool Inflate(const uint8_t* src, size_t srcLen, Bytes& out, size_t sizeHint);
uint32_t Crc32(const uint8_t* p, size_t n);
// Writes a copy of a ZIP archive. Entries keep their original (compressed) data, except
// those listed in 'replace' (entry name -> new content), which are stored uncompressed.
bool ZipRewrite(const Bytes& file, const std::vector<std::pair<std::string, Bytes>>& replace, Bytes& out, std::wstring& err);
