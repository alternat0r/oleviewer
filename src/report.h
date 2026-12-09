// report.h - analysis report export: PDF, DOCX, plain text, JSON
#pragma once
#include "analysis.h"

enum ReportFormat { RF_TEXT, RF_JSON, RF_DOCX, RF_PDF };

struct ReportOptions {
    bool includeSource = true;          // full VBA source code
    bool includeDiagrams = true;        // OLE / macro flow diagrams (PDF vector, DOCX image)
};

ReportFormat ReportFormatFromPath(const std::wstring& path);
std::wstring GraphToText(const Graph& g);
bool WriteReport(const Document& doc, const Analysis& a, const std::wstring& path, ReportFormat f,
                 const ReportOptions& opt, std::wstring& err);
