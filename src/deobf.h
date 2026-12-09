// deobf.h - static de-obfuscation of VBA macros. Nothing is executed: string expressions are
// evaluated with a small interpreter that only knows pure functions (Chr, Mid, Replace, ...),
// then the resulting command lines are peeled layer by layer (cmd ^ escapes, cmd FOR-index
// scrambling, PowerShell -EncodedCommand, Base64).
#pragma once
#include "doc.h"
#include "explain.h"
#include <map>
#include <set>

struct DecodedLayer { std::wstring title, text; };

struct DecodedChain {
    int module = -1, line = 0;           // where the command is used (1-based line)
    std::wstring proc, sink;             // procedure and call, e.g. "WScript.Shell.Run"
    int pieces = 0;                      // string literals that were joined to build it
    std::vector<DecodedLayer> layers;    // [0] = value of the VBA expression, then each peeled layer
};

struct DecodedString { int module = -1, line = 0; std::wstring value; };

struct ScriptFacts {                                   // what was found in a dropped script
    int node = -1;
    std::wstring language;
    bool hidden = false, signature = false, eval = false, pieceNames = false, wmi = false;
    std::vector<std::wstring> objects;                 // COM objects created
};

struct Deobf {
    std::map<int, std::map<size_t, LineNote>> notes;    // module node id -> 0-based line -> note
    std::vector<DecodedChain> chains;
    std::vector<DecodedString> strings;                 // other notable built strings
    std::set<std::wstring> builders;                    // lower-case names of string-building functions
    std::map<std::wstring, std::wstring> rename;        // lower-case identifier -> readable name
    int junkLines = 0, randomNames = 0, names = 0;
    std::vector<ScriptFacts> scripts;
    std::set<int> notesOnly;                            // modules whose notes replace the VBA explanations (XLM)
};

// VBA modules (NK_VBA) in 'modules' plus every Excel 4.0 macro sheet (NK_XLM) of the document.
void Deobfuscate(const Document& doc, const std::vector<int>& modules, Deobf& out);
void PeelChain(DecodedChain& c);                       // adds the cmd / PowerShell / Base64 layers
void XlmEmulate(const Document& doc, Deobf& out);      // xlmemu.cpp
void ScriptEmulate(const Document& doc, Deobf& out);   // script.cpp

// Plain-text listing of everything decoded (GUI "Decoded commands" view, CLI, reports).
std::wstring DecodedText(const Deobf& d, const Document& doc);

// Renames identifiers in one VBA source line (strings, comments and .members untouched).
std::wstring RenameLine(const std::wstring& line, const std::map<std::wstring, std::wstring>& ren);
// Renames whole words anywhere in a text (used for explanation notes).
std::wstring RenameWords(const std::wstring& text, const std::map<std::wstring, std::wstring>& ren);
