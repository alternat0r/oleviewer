// graph.h - flow diagram model, layered auto-layout and renderer-independent drawing
#pragma once
#include <string>
#include <vector>
#include <cstdint>

enum GStyle {
    GS_DOC, GS_CONTAINER, GS_VBAPROJECT, GS_MODULE, GS_PAYLOAD, GS_OBJECT, GS_EXTERNAL,
    GS_TRIGGER, GS_PROC, GS_PROC_AUTO, GS_API_HIGH, GS_API_MED, GS_COUNT
};

#define GT_DECODED (-2)

struct GNode {
    std::wstring title, sub;     // two text lines
    GStyle style = GS_PROC;
    int ref = -1;                // document node id (OLE flow) or procedure index (macro flow)
    int tnode = -1;              // where a click goes: document node id, or GT_DECODED for the "Decoded commands" view
    int tline = 0;               // 1-based line to select first (0 = none)
    std::wstring tfind;          // text to find after jumping; several searches separated by '\n' (each starts after the previous match)
    int layer = 0, order = 0;
    float x = 0, y = 0, w = 0, h = 0;
};

struct GEdge { int a, b; bool dashed = false; bool back = false; };

struct Graph {
    std::wstring title;          // e.g. "Macro flow"
    std::vector<GNode> nodes;
    std::vector<GEdge> edges;
    float width = 0, height = 0; // after Layout(), in points

    int AddNode(const std::wstring& title, const std::wstring& sub, GStyle s, int ref);
    void AddEdge(int a, int b, bool dashed = false);
    void SetTarget(int id, int node, const std::wstring& find = L"", int line = 0);
    void Layout();
    int HitTest(float x, float y) const;
};

// Minimal vector canvas implemented by the GDI+ view, the PDF writer and the PNG exporter.
// Coordinates are in points, y grows downwards; colors are 0xRRGGBB.
class Canvas {
public:
    virtual ~Canvas() {}
    virtual void RoundRect(float x, float y, float w, float h, float r, uint32_t fill, uint32_t stroke, float sw, bool dashed) = 0;
    virtual void Bezier(const float* p8, uint32_t color, float width, bool dashed) = 0;   // 4 points
    virtual void Triangle(const float* p6, uint32_t color) = 0;
    virtual void Text(float x, float baseline, const std::wstring& s, float size, bool bold, uint32_t color) = 0;
};

// Draws the laid-out graph with its origin at (ox, oy). highlight = node index or -1.
void DrawGraph(const Graph& g, Canvas& c, float ox, float oy, int highlight = -1);
// Helvetica / Arial advance width in points.
float TextWidth(const std::wstring& s, float size, bool bold);
void StyleColors(GStyle s, uint32_t& fill, uint32_t& stroke, uint32_t& text);
