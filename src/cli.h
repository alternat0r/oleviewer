// cli.h - command line front end + extraction helpers shared with the GUI
#pragma once
#include "doc.h"
#include "appinfo.h"

#define WIDEN2(s) L##s
#define WIDEN(s) WIDEN2(s)
#define OLEVIEW_VERSION WIDEN(VER_STR)

// Returns the process exit code, or -1 when argv does not hold a CLI command (start the GUI).
int RunCli(int argc, wchar_t** argv);
bool IsCliCommand(const wchar_t* arg);
extern bool g_cliConsoleBinary;     // true in oleviewer.com (can prompt on the console)
std::wstring CliUsage();

bool WriteBytes(const std::wstring& file, const Bytes& data);
// Extracts a node and its subtree into dir; returns number of files written.
int ExtractTree(const Document& doc, int node, const std::wstring& dir);
std::wstring DefaultExtractName(const Node& n);
