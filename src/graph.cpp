// graph.cpp - layered (Sugiyama-style) layout: layers by longest path, barycenter ordering
#include "graph.h"
#include <algorithm>

static const uint16_t kHelv[95] = {
    278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,
    278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,
    611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,
    556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584 };
static const uint16_t kHelvB[95] = {
    278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,
    333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,
    611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,
    611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584 };

float TextWidth(const std::wstring& s, float size, bool bold) {
    const uint16_t* t = bold ? kHelvB : kHelv;
    unsigned sum = 0;
    for (wchar_t c : s) sum += (c >= 32 && c < 127) ? t[c - 32] : 556;
    return sum * size / 1000.0f;
}

void StyleColors(GStyle s, uint32_t& fill, uint32_t& stroke, uint32_t& text) {
    text = 0x1F2328;
    switch (s) {
    case GS_DOC:        fill = 0x1E5AAA; stroke = 0x143F78; text = 0xFFFFFF; break;
    case GS_CONTAINER:  fill = 0xE3EEFB; stroke = 0x4F81BD; break;
    case GS_VBAPROJECT: fill = 0xEFE6FA; stroke = 0x7E57C2; break;
    case GS_MODULE:     fill = 0xF6F0FD; stroke = 0x9575CD; break;
    case GS_PAYLOAD:    fill = 0xFFE9CC; stroke = 0xE07B00; break;
    case GS_OBJECT:     fill = 0xE8EAEE; stroke = 0x5F697D; break;
    case GS_EXTERNAL:   fill = 0xFDE7E7; stroke = 0xC62828; break;
    case GS_TRIGGER:    fill = 0x2E7D32; stroke = 0x1B5E20; text = 0xFFFFFF; break;
    case GS_PROC:       fill = 0xF4F6F8; stroke = 0x8A94A6; break;
    case GS_PROC_AUTO:  fill = 0xE6F4E7; stroke = 0x2E7D32; break;
    case GS_API_HIGH:   fill = 0xD32F2F; stroke = 0x9A0007; text = 0xFFFFFF; break;
    case GS_API_MED:    fill = 0xFFF3CD; stroke = 0xC79100; break;
    default:            fill = 0xFFFFFF; stroke = 0x808080; break;
    }
}

int Graph::AddNode(const std::wstring& t, const std::wstring& s, GStyle st, int ref) {
    GNode n; n.title = t; n.sub = s; n.style = st; n.ref = ref;
    nodes.push_back(n);
    return (int)nodes.size() - 1;
}

void Graph::SetTarget(int id, int node, const std::wstring& find, int line) {
    if (id < 0 || (size_t)id >= nodes.size() || (node < 0 && node != GT_DECODED)) return;
    nodes[id].tnode = node; nodes[id].tfind = find; nodes[id].tline = line;
}

void Graph::AddEdge(int a, int b, bool dashed) {
    if (a < 0 || b < 0 || a == b) return;
    for (auto& e : edges) if (e.a == a && e.b == b) return;
    edges.push_back({ a, b, dashed, false });
}

int Graph::HitTest(float x, float y) const {
    for (size_t i = nodes.size(); i-- > 0;) {
        const GNode& n = nodes[i];
        if (x >= n.x && x <= n.x + n.w && y >= n.y && y <= n.y + n.h) return (int)i;
    }
    return -1;
}

void Graph::Layout() {
    const size_t n = nodes.size();
    const float gapX = 56, gapY = 14, margin = 16;
    width = height = 0;
    if (!n) return;
    std::vector<std::vector<int>> out(n), in(n);

    // 1. Mark back edges with an iterative DFS so cycles (recursion) do not break layering.
    std::vector<int> state(n, 0);              // 0 new, 1 on stack, 2 done
    for (auto& e : edges) out[e.a].push_back((int)(&e - &edges[0]));
    for (size_t s = 0; s < n; s++) {
        if (state[s]) continue;
        std::vector<std::pair<int, size_t>> st{ { (int)s, 0 } };
        state[s] = 1;
        while (!st.empty()) {
            auto& top = st.back();
            if (top.second < out[top.first].size()) {
                GEdge& e = edges[out[top.first][top.second++]];
                if (state[e.b] == 1) e.back = true;
                else if (!state[e.b]) { state[e.b] = 1; st.push_back({ e.b, 0 }); }
            } else { state[top.first] = 2; st.pop_back(); }
        }
    }
    for (auto& v : out) v.clear();
    for (auto& e : edges) if (!e.back) { out[e.a].push_back(e.b); in[e.b].push_back(e.a); }

    // 2. Longest-path layering over the DAG (Kahn order).
    std::vector<int> indeg(n), queue;
    for (size_t i = 0; i < n; i++) { indeg[i] = (int)in[i].size(); nodes[i].layer = 0; if (!indeg[i]) queue.push_back((int)i); }
    for (size_t qi = 0; qi < queue.size(); qi++) {
        int u = queue[qi];
        for (int v : out[u]) {
            nodes[v].layer = std::max(nodes[v].layer, nodes[u].layer + 1);
            if (--indeg[v] == 0) queue.push_back(v);
        }
    }
    int layers = 0;
    for (auto& nd : nodes) layers = std::max(layers, nd.layer + 1);
    std::vector<std::vector<int>> L(layers);
    for (size_t i = 0; i < n; i++) L[nodes[i].layer].push_back((int)i);

    // 3. Barycenter ordering, a few down/up sweeps.
    auto setOrder = [&](std::vector<int>& lay) { for (size_t k = 0; k < lay.size(); k++) nodes[lay[k]].order = (int)k; };
    for (auto& lay : L) setOrder(lay);
    for (int sweep = 0; sweep < 4; sweep++) {
        bool down = sweep % 2 == 0;
        for (int li = down ? 1 : layers - 2; down ? li < layers : li >= 0; li += down ? 1 : -1) {
            std::vector<std::pair<float, int>> key;
            for (int v : L[li]) {
                const auto& nb = down ? in[v] : out[v];
                float s = 0; int c = 0;
                for (int u : nb) if (nodes[u].layer == li + (down ? -1 : 1)) { s += (float)nodes[u].order; c++; }
                key.push_back({ c ? s / c : (float)nodes[v].order, v });
            }
            std::stable_sort(key.begin(), key.end(), [](const std::pair<float, int>& a, const std::pair<float, int>& b) { return a.first < b.first; });
            for (size_t k = 0; k < key.size(); k++) L[li][k] = key[k].second;
            setOrder(L[li]);
        }
    }

    // 4. Sizes and coordinates (columns left -> right).
    for (auto& nd : nodes) {
        float tw = std::max(TextWidth(nd.title, 10, true), TextWidth(nd.sub, 8, false));
        nd.w = std::min(std::max(tw + 24, 90.0f), 320.0f);
        nd.h = nd.sub.empty() ? 28.0f : 40.0f;
    }
    std::vector<float> colH(layers, 0), colW(layers, 0);
    for (int li = 0; li < layers; li++) {
        for (int v : L[li]) { colH[li] += nodes[v].h + gapY; colW[li] = std::max(colW[li], nodes[v].w); }
        colH[li] -= gapY;
    }
    float maxH = *std::max_element(colH.begin(), colH.end());
    float x = margin;
    for (int li = 0; li < layers; li++) {
        float y = margin + (maxH - colH[li]) / 2;
        for (int v : L[li]) {
            nodes[v].x = x + (colW[li] - nodes[v].w) / 2;
            nodes[v].y = y;
            y += nodes[v].h + gapY;
        }
        x += colW[li] + gapX;
    }
    width = x - gapX + margin;
    height = maxH + 2 * margin;
}

static std::wstring Ellipsize(const std::wstring& s, float size, bool bold, float maxW) {
    if (TextWidth(s, size, bold) <= maxW) return s;
    std::wstring t = s;
    while (!t.empty() && TextWidth(t + L"...", size, bold) > maxW) t.pop_back();
    return t + L"...";
}

void DrawGraph(const Graph& g, Canvas& c, float ox, float oy, int highlight) {
    // Edges first (under the nodes): cubic curve from the right side of a to the left side of b.
    for (const GEdge& e : g.edges) {
        const GNode& a = g.nodes[e.a];
        const GNode& b = g.nodes[e.b];
        float x0 = ox + a.x + a.w, y0 = oy + a.y + a.h / 2;
        float x1 = ox + b.x, y1 = oy + b.y + b.h / 2;
        uint32_t col = e.back ? 0x9E9E9E : (b.style == GS_API_HIGH ? 0xC62828 : b.style == GS_API_MED ? 0xC79100 : 0x6B7385);
        if (e.back) {                                   // loop back below the nodes
            x0 = ox + a.x + a.w / 2; y0 = oy + a.y + a.h;
            x1 = ox + b.x + b.w / 2; y1 = oy + b.y + b.h;
            float dip = std::max(y0, y1) + 30;
            float p[8] = { x0, y0, x0, dip, x1, dip, x1, y1 + 6 };
            c.Bezier(p, col, 1.0f, true);
            float t[6] = { x1, y1, x1 - 4, y1 + 7, x1 + 4, y1 + 7 };
            c.Triangle(t, col);
            continue;
        }
        float dx = std::max((x1 - x0) / 2, 20.0f);
        float p[8] = { x0, y0, x0 + dx, y0, x1 - dx, y1, x1 - 7, y1 };
        c.Bezier(p, col, e.dashed ? 1.0f : 1.3f, e.dashed);
        float t[6] = { x1, y1, x1 - 7, y1 - 4, x1 - 7, y1 + 4 };
        c.Triangle(t, col);
    }
    for (size_t i = 0; i < g.nodes.size(); i++) {
        const GNode& n = g.nodes[i];
        uint32_t fill, stroke, text;
        StyleColors(n.style, fill, stroke, text);
        bool hl = (int)i == highlight;
        c.RoundRect(ox + n.x, oy + n.y, n.w, n.h, 6, fill, hl ? 0xFFB300 : stroke, hl ? 2.5f : 1.2f, n.style == GS_EXTERNAL);
        std::wstring t = Ellipsize(n.title, 10, true, n.w - 12);
        float ty = oy + n.y + (n.sub.empty() ? n.h / 2 + 3.5f : 17);
        c.Text(ox + n.x + (n.w - TextWidth(t, 10, true)) / 2, ty, t, 10, true, text);
        if (!n.sub.empty()) {
            std::wstring s = Ellipsize(n.sub, 8, false, n.w - 12);
            uint32_t sc = (text == 0xFFFFFF) ? 0xE8EEF8 : 0x5A6270;
            c.Text(ox + n.x + (n.w - TextWidth(s, 8, false)) / 2, oy + n.y + 31, s, 8, false, sc);
        }
    }
}
