// doc.h - Unified document model: OLE storages/streams, OOXML parts, RTF objects,
//         embedded payloads (Ole10Native) and decompressed VBA macro source.
#pragma once
#include "cfb.h"

enum NodeKind { NK_ROOT, NK_STORAGE, NK_STREAM, NK_FOLDER, NK_PART, NK_PAYLOAD, NK_VBA, NK_OBJECT };
enum ViewHint { VH_AUTO, VH_HEX, VH_TEXT, VH_XML, VH_VBA, VH_STRINGS };

struct Node {
    std::wstring name;          // display name (control chars rendered as [n])
    std::wstring path;          // '/' separated path from the root
    NodeKind kind = NK_STREAM;
    bool hasData = false;
    Bytes data;
    std::wstring text;          // decoded text (VBA source)
    std::wstring info;          // one line of extra details
    int parent = -1;
    std::vector<int> children;
    // VBA modules only
    std::wstring vbaStream;     // module stream name inside the VBA storage
    unsigned codepage = 1252;   // project codepage used to encode the source
    bool modified = false;      // source edited in memory, not saved yet
};

class Document {
public:
    bool Load(const std::wstring& file, std::wstring& err);
    const std::vector<Node>& Nodes() const { return m_nodes; }
    const Node& Get(int i) const { return m_nodes[i]; }
    int Find(const std::wstring& path) const;     // exact or case-insensitive path match
    std::wstring FileName() const { return m_file; }
    std::wstring Format() const { return m_format; }

    // Static helpers shared by GUI and CLI.
    static ViewHint Detect(const Node& n);
    static std::wstring SafeFileName(const std::wstring& s);
    static std::wstring KindName(NodeKind k);

    // Macro editing. SetVbaSource replaces a module's source in memory; SaveAs writes a
    // copy of the document with every edited module stored as source only and the
    // compiled VBA cache cleared, so Office recompiles from the new source.
    bool SetVbaSource(int node, const std::wstring& text, std::wstring& err);
    bool Modified() const;
    bool SaveAs(const std::wstring& path, std::wstring& err) const;

private:
    int Add(int parent, NodeKind k, const std::wstring& name);
    void AddContainer(int parent, const Bytes& data, int depth);
    void AddCfb(int parent, const Bytes& data, int depth);
    void AddZip(int parent, const Bytes& data, int depth);
    void AddRtf(int parent, const Bytes& data, int depth);
    void AddVba(int vbaStorage, const class Cfb& cfb, uint32_t vbaId);
    void Probe(int node, int depth);   // look inside a stream for nested containers / payloads
    int ContainerOf(int node) const;   // nearest ancestor that holds the bytes 'node' lives in
    bool Rebuild(int container, const Bytes& base, int child, const Bytes& childBytes, Bytes& out, std::wstring& err) const;
    bool RewriteVba(int vbaStorage, const Bytes& base, Bytes& out, std::wstring& err) const;

    std::vector<Node> m_nodes;
    std::wstring m_file, m_format;
};

bool VbaDecompress(const uint8_t* p, size_t n, Bytes& out);
bool VbaCompress(const uint8_t* p, size_t n, Bytes& out);     // MS-OVBA 2.4.1 compression
std::wstring Widen(const std::string& s, unsigned cp);
