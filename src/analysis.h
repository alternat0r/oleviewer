// analysis.h - document triage: hashes, VBA procedures + call graph, indicators, IOCs, flow graphs
#pragma once
#include "doc.h"
#include "graph.h"

struct VbaProc {
    int module = -1;                    // document node id of the module (NK_VBA)
    std::wstring name, kind;            // kind: Sub / Function / Property
    int line = 0, endLine = 0;          // 1-based source lines
    bool autoExec = false;
    std::vector<int> calls;             // indices into Analysis::procs
    std::vector<std::wstring> apis;     // suspicious keywords used in the body
};

enum Severity { SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH };

struct Finding {
    Severity sev = SEV_INFO;
    std::wstring category, title, detail, location;
};

struct Ioc { std::wstring type, value, location; };

struct NodeHash { int node; std::wstring sha256; };

struct Analysis {
    std::wstring fileName, filePath, format;
    uint64_t fileSize = 0;
    std::wstring md5, sha1, sha256;
    int streams = 0, storages = 0, parts = 0, macros = 0, objects = 0;
    std::vector<int> modules;           // NK_VBA node ids
    std::vector<VbaProc> procs;
    std::vector<Finding> findings;
    std::vector<Ioc> iocs;
    std::vector<NodeHash> hashes;       // sha256 of every node with data
    int score = 0;                      // 0..100
    std::wstring verdict;               // Clean / Low / Suspicious / Malicious-looking
    Graph oleFlow, macroFlow;
};

void Analyze(const Document& doc, Analysis& a);
const wchar_t* SeverityName(Severity s);
bool HashBytes(const wchar_t* alg, const uint8_t* p, size_t n, std::wstring& hex);   // "MD5", "SHA1", "SHA256"
