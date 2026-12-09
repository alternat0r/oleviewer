// graphview.h - interactive flow diagram control (GDI+), PNG rendering
#pragma once
#include <windows.h>
#include "graph.h"
#include "cfb.h"

#define GV_CLASS L"OleViewerGraph"
#define GVN_ACTIVATE (WM_APP + 2)        // sent to parent: wParam = graph node index (double-click / Enter)

void GraphView_Register(HINSTANCE hi);
void GraphView_SetGraph(HWND h, const Graph* g);   // not owned; null clears
void GraphView_Fit(HWND h);
void GraphView_Zoom(HWND h, int delta);            // +1 / -1, 0 = 100 %
int  GraphView_Hover(HWND h);

// Renders a graph to PNG bytes at the given scale (1.0 = 1 px per point).
bool RenderGraphPng(const Graph& g, float scale, Bytes& png);
