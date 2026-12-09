// render.h - turns node content into colored lines (shared by GUI and CLI)
#pragma once
#include "doc.h"
#include "explain.h"
#include <map>

enum Color : uint8_t {
    C_TEXT, C_KEYWORD, C_STRING, C_COMMENT, C_NUMBER, C_TAG, C_ATTR, C_PUNCT,
    C_OFFSET, C_HEX, C_HEXZERO, C_HEXHIGH, C_ASCII, C_DIM, C_ALERT, C_NOTE, C_COUNT
};

struct Span { uint32_t start, len; Color color; };
struct Line { std::wstring text; std::vector<Span> spans; };

class LineSource {
public:
    virtual ~LineSource() {}
    virtual size_t Count() const = 0;
    virtual void Get(size_t i, Line& out) const = 0;
    virtual size_t MaxWidth() const = 0;
    virtual size_t LineNo(size_t i) const { return i + 1; }             // number shown in the gutter
    virtual size_t IndexOf(size_t lineNo) const { return lineNo ? lineNo - 1 : 0; }
    virtual std::wstring Note(size_t) const { return L""; }            // explanation of a line, if any
};

// Options for the VBA view.
struct VbaView {
    bool explain = false;                                       // plain-English comment per statement
    bool hideJunk = false;                                      // drop lines the de-obfuscator marked as junk
    const std::map<size_t, LineNote>* notes = nullptr;          // de-obfuscator notes for this module
    const std::map<std::wstring, std::wstring>* rename = nullptr;   // readable names
    bool notesOnly = false;                                     // Excel 4.0 sheets: the notes are the explanations
};

// Creates the line source for a node in the requested mode (VH_AUTO resolves via Detect).
// explain: VBA mode only - append a plain-English comment to each statement (see explain.h).
LineSource* CreateSource(const Node& n, ViewHint mode, bool explain = false);
LineSource* CreateSource(const Node& n, ViewHint mode, const VbaView& v);
// "Decoded commands" text (deobf.h DecodedText): headings, layers and URLs colored.
LineSource* CreateDecodedSource(const std::wstring& text);
std::wstring DecodeText(const Bytes& d);
