// main.cpp - entry points.
//  oleviewer.exe : GUI subsystem; runs CLI commands too (attaching to the parent console).
//  oleviewer.com : optional console-subsystem twin (built with OLEVIEW_CONSOLE) so shells wait
//                for CLI output; it forwards GUI launches to oleviewer.exe next to it.
#include <windows.h>
#include <shellapi.h>
#include <stdlib.h>
#include "cli.h"

int RunGui(HINSTANCE hi, const wchar_t* file);

#ifdef OLEVIEW_CONSOLE
int wmain(int argc, wchar_t** argv) {
    g_cliConsoleBinary = true;
    int rc = RunCli(argc, argv);
    if (rc >= 0) return rc;
    // Not a CLI command: hand over to the GUI executable with the same arguments.
    wchar_t exe[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH * 2);
    if (!n || n >= MAX_PATH * 2) return 1;
    wchar_t* dot = wcsrchr(exe, L'.');
    if (dot) lstrcpyW(dot, L".exe");
    std::wstring args;
    for (int i = 1; i < argc; i++) { args += L"\""; args += argv[i]; args += L"\" "; }
    HINSTANCE r = ShellExecuteW(nullptr, L"open", exe, args.c_str(), nullptr, SW_SHOWNORMAL);
    return (INT_PTR)r > 32 ? 0 : 1;
}
#else
int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, LPWSTR, int) {
    // The CRT already split the command line (__wargv): no shell32 load needed at startup.
    int argc = __argc;
    wchar_t** argv = __wargv;
    int rc = RunCli(argc, argv);
    if (rc < 0) rc = RunGui(hi, argc > 1 ? argv[1] : nullptr);
    return rc;
}
#endif
