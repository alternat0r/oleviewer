// explain.h - plain-English explanations for VBA source lines (rule based, no execution)
#pragma once
#include <string>
#include <vector>

#include <map>

// Extra knowledge about a line from the de-obfuscator (deobf.h): the value a statement builds,
// or that the line is junk. 'text' replaces the statement description; junk lines get only 'text'.
struct LineNote { std::wstring text; bool junk = false; };

// One entry per physical line; empty when there is nothing useful to say
// (blank lines, comments, continuation lines of a statement explained above).
std::vector<std::wstring> ExplainVbaLines(const std::vector<std::wstring>& lines,
                                          const std::map<size_t, LineNote>* notes = nullptr);

// Prefix used for the explanation comment appended to a source line.
#define EXPLAIN_PREFIX L"' \x00BB "
