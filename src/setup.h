// setup.h - first-run disclaimer, portable INI location, per-user install / uninstall
#pragma once
#include <string>

// oleviewer.ini next to the executable, or %APPDATA%\OleViewer\oleviewer.ini when that folder is read-only.
std::wstring AppIniPath();

const wchar_t* DisclaimerText();
bool DisclaimerAccepted();
void SetDisclaimerAccepted();

// Per-user installation (no admin rights): %LOCALAPPDATA%\Programs\OleViewer, Start menu shortcut,
// "Apps & features" entry, user PATH (optional) and "Open with" registration for Office files.
std::wstring InstallDir();
bool InstallApp(bool addToPath, std::wstring& log);
// Removes everything InstallApp created. When the running executable lives in the install
// folder, the folder is deleted by a short-lived helper after this process exits.
bool UninstallApp(std::wstring& log);
