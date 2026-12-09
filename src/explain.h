// explain.h - plain-English explanations for VBA source lines (rule based, no execution)
#pragma once
#include <string>
#include <vector>

// One entry per physical line; empty when there is nothing useful to say
// (blank lines, comments, continuation lines of a statement explained above).
std::vector<std::wstring> ExplainVbaLines(const std::vector<std::wstring>& lines);

// Prefix used for the explanation comment appended to a source line.
#define EXPLAIN_PREFIX L"' \x00BB "
