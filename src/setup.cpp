// setup.cpp - disclaimer state, INI location, per-user install / uninstall
#include <windows.h>
#include <shlobj.h>
#include "setup.h"
#include "appinfo.h"
#include "version.h"

#define W2(s) L##s
#define W1(s) W2(s)

static const wchar_t* kUninstallKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OleViewer";
static const wchar_t* kAppKey = L"Software\\Classes\\Applications\\oleviewer.exe";
static const wchar_t* kExts[] = { L".doc", L".dot", L".docm", L".dotm", L".docx", L".xls", L".xlt", L".xla", L".xlsm", L".xltm",
                                  L".xlam", L".xlsx", L".xlsb", L".ppt", L".pot", L".pps", L".pptm", L".potm", L".ppsm", L".pptx",
                                  L".rtf", L".msg", L".vsd", L".pub", nullptr };

static std::wstring Env(const wchar_t* name) {
    wchar_t b[MAX_PATH * 2];
    DWORD n = GetEnvironmentVariableW(name, b, MAX_PATH * 2);
    return n && n < MAX_PATH * 2 ? std::wstring(b, n) : std::wstring();
}

static std::wstring SelfPath() {
    wchar_t b[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, b, MAX_PATH * 2);
    return std::wstring(b, n);
}

static std::wstring DirOf(const std::wstring& p) { return p.substr(0, p.find_last_of(L'\\')); }
static bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

std::wstring AppIniPath() {
    static std::wstring cached;
    if (!cached.empty()) return cached;
    std::wstring dir = DirOf(SelfPath()) + L"\\", ini = dir + L"oleviewer.ini";
    if (!Exists(ini)) MoveFileW((dir + L"oleview.ini").c_str(), ini.c_str());      // pre-rename name
    if (Exists(ini)) return cached = ini;
    HANDLE t = CreateFileW((dir + L"oleviewer.ini.tmp").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (t != INVALID_HANDLE_VALUE) { CloseHandle(t); return cached = ini; }
    std::wstring app = Env(L"APPDATA");
    if (!app.empty()) {
        std::wstring d = app + L"\\OleViewer";
        CreateDirectoryW(d.c_str(), nullptr);
        return cached = d + L"\\oleviewer.ini";
    }
    return cached = ini;
}

// ------------------------------------------------------------------ disclaimer
const wchar_t* DisclaimerText() {
    return
        L"OleViewer is a tool for inspecting Microsoft Office documents. Use it only for lawful purposes, such as "
        L"document forensics, malware analysis, incident response, research, education, and examining files that you "
        L"own or are authorized to examine.\r\n\r\n"
        L"\x2022  Documents and the content extracted from them may contain live malware. OleViewer never runs macros, "
        L"but extracted payloads can be harmful if opened. Handle suspicious files in an isolated environment.\r\n\r\n"
        L"\x2022  Do not use OleViewer, including its macro editing feature, to create, modify or distribute malicious "
        L"documents, to evade security controls, or to access data you are not authorized to access.\r\n\r\n"
        L"\x2022  You are solely responsible for how you use this software and for complying with all applicable laws "
        L"and policies.\r\n\r\n"
        L"\x2022  The software is provided \"as is\", without warranty of any kind. The authors are not liable for any "
        L"damage or loss arising from its use.";
}

bool DisclaimerAccepted() { return GetPrivateProfileIntW(L"Settings", L"DisclaimerAccepted", 0, AppIniPath().c_str()) == 1; }
void SetDisclaimerAccepted() { WritePrivateProfileStringW(L"Settings", L"DisclaimerAccepted", L"1", AppIniPath().c_str()); }

// ------------------------------------------------------------------ install
std::wstring InstallDir() {
    std::wstring la = Env(L"LOCALAPPDATA");
    return la.empty() ? std::wstring() : la + L"\\Programs\\OleViewer";
}

static std::wstring ShortcutPath() {
    std::wstring app = Env(L"APPDATA");
    return app.empty() ? app : app + L"\\Microsoft\\Windows\\Start Menu\\Programs\\OleViewer.lnk";
}

static bool SetStr(HKEY k, const wchar_t* name, const std::wstring& v, DWORD type = REG_SZ) {
    return RegSetValueExW(k, name, 0, type, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}
static void SetDword(HKEY k, const wchar_t* name, DWORD v) { RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v)); }

static bool SamePath(std::wstring a, std::wstring b) {
    while (!a.empty() && a.back() == L'\\') a.pop_back();
    while (!b.empty() && b.back() == L'\\') b.pop_back();
    return !_wcsicmp(a.c_str(), b.c_str());
}

// Adds (add=true) or removes 'dir' in the user's PATH. Returns true when PATH changed.
static bool EditUserPath(const std::wstring& dir, bool add) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ | KEY_WRITE, &k) != ERROR_SUCCESS) return false;
    DWORD type = REG_EXPAND_SZ, size = 0;
    std::wstring path;
    if (RegQueryValueExW(k, L"Path", nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size) {
        path.resize(size / sizeof(wchar_t));
        RegQueryValueExW(k, L"Path", nullptr, &type, (BYTE*)&path[0], &size);
        while (!path.empty() && path.back() == 0) path.pop_back();
    } else type = REG_EXPAND_SZ;
    if (type != REG_SZ) type = REG_EXPAND_SZ;
    // Only our own entry is added or removed; every other character of PATH stays as it was.
    bool found = false;
    std::wstring result;
    for (size_t s = 0;;) {
        size_t e = path.find(L';', s);
        std::wstring part = path.substr(s, e == std::wstring::npos ? std::wstring::npos : e - s);
        if (!part.empty() && SamePath(part, dir)) found = true;
        else { if (s) result += L';'; result += part; }
        if (e == std::wstring::npos) break;
        s = e + 1;
    }
    if (!result.empty() && result[0] == L';' && !path.empty() && path[0] != L';') result.erase(0, 1);
    bool changed = false;
    if (add && !found) {
        result = path + (path.empty() || path.back() == L';' ? L"" : L";") + dir;
        changed = true;
    } else if (!add && found) changed = true;
    if (changed) {
        if (result.empty()) RegDeleteValueW(k, L"Path");
        else SetStr(k, L"Path", result, type);
    }
    RegCloseKey(k);
    if (changed) {
        // Tell Explorer and others that the environment changed. A broadcast waits on every top-level
        // window in turn, so it runs on a worker thread and we give up waiting after 3 seconds.
        HANDLE th = CreateThread(nullptr, 0, [](LPVOID) -> DWORD {
            DWORD_PTR r;
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG | SMTO_BLOCK, 300, &r);
            return 0;
        }, nullptr, 0, nullptr);
        if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    }
    return changed;
}

// Deletes an HKCU key only when it has neither values nor subkeys.
static void DeleteKeyIfEmpty(const std::wstring& path) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    DWORD subkeys = 1, values = 1;
    RegQueryInfoKeyW(k, nullptr, nullptr, nullptr, &subkeys, nullptr, nullptr, &values, nullptr, nullptr, nullptr, nullptr);
    RegCloseKey(k);
    if (!subkeys && !values) RegDeleteKeyW(HKEY_CURRENT_USER, path.c_str());
}

static bool CreateShortcut(const std::wstring& lnk, const std::wstring& target, const std::wstring& dir) {
    HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool ok = false;
    IShellLinkW* sl = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, (void**)&sl))) {
        sl->SetPath(target.c_str());
        sl->SetWorkingDirectory(dir.c_str());
        sl->SetDescription(W1(APP_DESCRIPTION));
        sl->SetIconLocation(target.c_str(), 0);
        IPersistFile* pf = nullptr;
        if (SUCCEEDED(sl->QueryInterface(IID_IPersistFile, (void**)&pf))) { ok = SUCCEEDED(pf->Save(lnk.c_str(), TRUE)); pf->Release(); }
        sl->Release();
    }
    if (SUCCEEDED(init)) CoUninitialize();
    return ok;
}

bool InstallApp(bool addToPath, std::wstring& log) {
    std::wstring dst = InstallDir();
    if (dst.empty()) { log += L"LOCALAPPDATA is not set.\n"; return false; }
    std::wstring self = SelfPath(), base = self.substr(0, self.find_last_of(L'.'));
    std::wstring srcExe = base + L".exe", srcCom = base + L".com";
    if (!Exists(srcExe)) { log += L"oleviewer.exe was not found next to this program.\n"; return false; }
    CreateDirectoryW(DirOf(dst).c_str(), nullptr);
    CreateDirectoryW(dst.c_str(), nullptr);
    std::wstring exe = dst + L"\\oleviewer.exe", com = dst + L"\\oleviewer.com";
    if (SamePath(DirOf(self), dst)) log += L"Running from the install folder: files are already in place.\n";
    else {
        if (!CopyFileW(srcExe.c_str(), exe.c_str(), FALSE)) {
            log += L"Cannot copy oleviewer.exe to " + dst + L" (is OleViewer running from there? close it and retry).\n";
            return false;
        }
        log += L"Copied oleviewer.exe to " + dst + L"\n";
        if (Exists(srcCom)) {
            if (CopyFileW(srcCom.c_str(), com.c_str(), FALSE)) log += L"Copied oleviewer.com (console version)\n";
            else log += L"Warning: could not copy oleviewer.com\n";
        }
        std::wstring ini = AppIniPath(), dstIni = dst + L"\\oleviewer.ini";
        if (Exists(ini) && !Exists(dstIni)) CopyFileW(ini.c_str(), dstIni.c_str(), TRUE);
    }
    WritePrivateProfileStringW(L"Settings", L"DisclaimerAccepted", L"1", (dst + L"\\oleviewer.ini").c_str());

    std::wstring lnk = ShortcutPath();
    if (!lnk.empty() && CreateShortcut(lnk, exe, dst)) log += L"Created Start menu shortcut\n";
    else log += L"Warning: could not create the Start menu shortcut\n";

    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kUninstallKey, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr) == ERROR_SUCCESS) {
        DWORD kb = 0;
        for (const std::wstring& f : { exe, com }) {
            WIN32_FILE_ATTRIBUTE_DATA fa;
            if (GetFileAttributesExW(f.c_str(), GetFileExInfoStandard, &fa)) kb += (fa.nFileSizeLow + 1023) / 1024;
        }
        SetStr(k, L"DisplayName", W1(APP_NAME));
        SetStr(k, L"DisplayVersion", W1(VER_STR));
        SetStr(k, L"DisplayIcon", exe);
        SetStr(k, L"InstallLocation", dst);
        SetStr(k, L"UninstallString", L"\"" + exe + L"\" --uninstall");
        SetStr(k, L"QuietUninstallString", L"\"" + exe + L"\" --uninstall --quiet");
        SetStr(k, L"URLInfoAbout", W1(APP_GITHUB_URL));
        SetDword(k, L"NoModify", 1); SetDword(k, L"NoRepair", 1); SetDword(k, L"EstimatedSize", kb);
        SetDword(k, L"VersionMajor", VER_MAJOR); SetDword(k, L"VersionMinor", VER_MINOR);
        RegCloseKey(k);
        log += L"Registered in Settings > Apps (uninstall entry)\n";
    } else log += L"Warning: could not write the uninstall entry\n";

    if (RegCreateKeyExW(HKEY_CURRENT_USER, kAppKey, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr) == ERROR_SUCCESS) {
        SetStr(k, L"FriendlyAppName", W1(APP_NAME));
        HKEY c;
        if (RegCreateKeyExW(k, L"shell\\open\\command", 0, nullptr, 0, KEY_WRITE, nullptr, &c, nullptr) == ERROR_SUCCESS) {
            SetStr(c, nullptr, L"\"" + exe + L"\" \"%1\"");
            RegCloseKey(c);
        }
        if (RegCreateKeyExW(k, L"SupportedTypes", 0, nullptr, 0, KEY_WRITE, nullptr, &c, nullptr) == ERROR_SUCCESS) {
            for (int i = 0; kExts[i]; i++) SetStr(c, kExts[i], L"");
            RegCloseKey(c);
        }
        RegCloseKey(k);
        for (int i = 0; kExts[i]; i++) {
            std::wstring key = std::wstring(L"Software\\Classes\\") + kExts[i] + L"\\OpenWithList\\oleviewer.exe";
            if (RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &c, nullptr) == ERROR_SUCCESS) RegCloseKey(c);
        }
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
        log += L"Added \"Open with > OleViewer\" for Office documents (existing defaults are unchanged)\n";
    }

    if (addToPath) {
        if (EditUserPath(dst, true)) log += L"Added " + dst + L" to your PATH (new terminals can run 'oleviewer')\n";
        else log += L"PATH already contains " + dst + L"\n";
    }
    log += L"\nOleViewer " W1(VER_STR) L" is installed for the current user.\n";
    return true;
}

bool UninstallApp(std::wstring& log) {
    std::wstring dst = InstallDir();
    bool any = false;
    std::wstring lnk = ShortcutPath();
    if (!lnk.empty() && DeleteFileW(lnk.c_str())) { log += L"Removed Start menu shortcut\n"; any = true; }
    if (RegDeleteTreeW(HKEY_CURRENT_USER, kUninstallKey) == ERROR_SUCCESS) { log += L"Removed the Apps entry\n"; any = true; }
    if (RegDeleteTreeW(HKEY_CURRENT_USER, kAppKey) == ERROR_SUCCESS) { log += L"Removed \"Open with\" registration\n"; any = true; }
    for (int i = 0; kExts[i]; i++) {
        std::wstring owl = std::wstring(L"Software\\Classes\\") + kExts[i] + L"\\OpenWithList";
        RegDeleteKeyW(HKEY_CURRENT_USER, (owl + L"\\oleviewer.exe").c_str());
        DeleteKeyIfEmpty(owl);                       // the key, and the extension key, only if nothing else is inside
        DeleteKeyIfEmpty(std::wstring(L"Software\\Classes\\") + kExts[i]);
    }
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    if (!dst.empty() && EditUserPath(dst, false)) { log += L"Removed " + dst + L" from your PATH\n"; any = true; }

    // Settings fallback folder (only used when the program folder was read-only).
    std::wstring app = Env(L"APPDATA");
    if (!app.empty() && Exists(app + L"\\OleViewer\\oleviewer.ini")) {
        DeleteFileW((app + L"\\OleViewer\\oleviewer.ini").c_str());
        RemoveDirectoryW((app + L"\\OleViewer").c_str());
    }

    if (!dst.empty() && Exists(dst)) {
        any = true;
        if (SamePath(DirOf(SelfPath()), dst)) {
            // We are running from the folder being removed: delete it once this process has exited.
            std::wstring cmd = L"cmd.exe /d /c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"" + dst + L"\"";
            std::wstring tmp = Env(L"TEMP");
            STARTUPINFOW si = { sizeof(si) };
            PROCESS_INFORMATION pi;
            if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                               tmp.empty() ? nullptr : tmp.c_str(), &si, &pi)) {
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                log += L"Program folder " + dst + L" will be removed in a moment\n";
            } else log += L"Please delete " + dst + L" manually\n";
        } else {
            for (const wchar_t* f : { L"\\oleviewer.exe", L"\\oleviewer.com", L"\\oleviewer.ini" }) DeleteFileW((dst + f).c_str());
            if (RemoveDirectoryW(dst.c_str())) log += L"Removed " + dst + L"\n";
            else log += L"Could not remove " + dst + L" completely (files in use?)\n";
        }
    }
    log += any ? L"\nOleViewer has been uninstalled.\n" : L"OleViewer is not installed for the current user.\n";
    return true;
}
