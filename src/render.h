// render.h - turns node content into colored lines (shared by GUI and CLI)
#pragma once
#include "doc.h"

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
};

// Creates the line source for a node in the requested mode (VH_AUTO resolves via Detect).
// explain: VBA mode only - append a plain-English comment to each statement (see explain.h).
LineSource* CreateSource(const Node& n, ViewHint mode, bool explain = false);
std::wstring DecodeText(const Bytes& d);
