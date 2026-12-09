// doc.h - Unified document model: OLE storages/streams, OOXML parts, RTF objects,
//         embedded payloads (Ole10Native) and decompressed VBA macro source.
#pragma once
#include "cfb.h"
#include <memory>

struct XlmBook;
struct RtfInfo;
struct ExploitInfo;

enum NodeKind { NK_ROOT, NK_STORAGE, NK_STREAM, NK_FOLDER, NK_PART, NK_PAYLOAD, NK_VBA, NK_OBJECT, NK_XLM, NK_ASM, NK_VARS };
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
    // Excel 4.0 macro sheets (NK_XLM) and BIFF8 Workbook streams
    int xlmBook = -1, xlmSheet = -1;
    bool hot = false;           // drawn red and bold: an RTF file stored inside an Office Open XML document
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
    // What a VBA module is attached to, from its VB_Base attribute: "ThisDocument", "ThisWorkbook",
    // "Sheet", "UserForm", "Class" or "" (standard module).
    static std::wstring VbaRole(const Node& n);
    // Decoded BIFF8 workbook a node belongs to (Workbook stream or macro sheet), or null.
    const XlmBook* Book(const Node& n) const { return n.xlmBook >= 0 && n.xlmBook < (int)m_books.size() ? m_books[n.xlmBook].get() : nullptr; }
    size_t BookCount() const { return m_books.size(); }
    const XlmBook* BookAt(size_t i) const { return m_books[i].get(); }
    // RTF files (the item they were read from) and exploits found in Equation Editor data.
    struct RtfDoc { int node; std::shared_ptr<RtfInfo> info; };
    const std::vector<RtfDoc>& Rtfs() const { return m_rtf; }
    const std::vector<std::shared_ptr<ExploitInfo>>& Exploits() const { return m_exploits; }

    // Word document variables (name -> value), read from the .doc Table stream or word/settings.xml, and macro
    // droppers that rebuild a file from them (chunks -> Base64 -> optional XOR key).
    struct DocVar { std::wstring name, value; };
    struct VarDrop {
        int varsNode = -1, payloadNode = -1, moduleNode = -1;
        std::wstring prefix, keyName, key, fileName;   // chunk variable prefix, key variable, key text, file name variable's value
        int chunks = 0;
        size_t chars = 0;
        bool base64 = false, xorKey = false;
    };
    const std::vector<DocVar>& DocVars() const { return m_docVars; }
    const std::vector<VarDrop>& VarDrops() const { return m_varDrops; }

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
    void Probe(int node, int depth);
    void AddWorkbook(int node);
    void AddExploit(int node, bool scanCode = false);         // Equation Native data: FONT overflow + emulated exploit code
    int AddNative(int object, int depth);    // OLE1 native data of an RTF object; returns its item or -1        // BIFF8 Workbook stream: decryption, Excel 4.0 macro sheets   // look inside a stream for nested containers / payloads
    int ContainerOf(int node) const;   // nearest ancestor that holds the bytes 'node' lives in
    bool Rebuild(int container, const Bytes& base, int child, const Bytes& childBytes, Bytes& out, std::wstring& err) const;
    bool RewriteVba(int vbaStorage, const Bytes& base, Bytes& out, std::wstring& err) const;

    std::vector<Node> m_nodes;
    std::wstring m_file, m_format;
    std::vector<std::shared_ptr<XlmBook>> m_books;
    std::vector<RtfDoc> m_rtf;
    std::vector<std::shared_ptr<ExploitInfo>> m_exploits;
    std::vector<DocVar> m_docVars;
    std::vector<VarDrop> m_varDrops;
    void AddDocVars(int root, const Bytes& file);
    void DecodeVarDrops();
};

bool VbaDecompress(const uint8_t* p, size_t n, Bytes& out);
bool VbaCompress(const uint8_t* p, size_t n, Bytes& out);     // MS-OVBA 2.4.1 compression
std::wstring Widen(const std::string& s, unsigned cp);
