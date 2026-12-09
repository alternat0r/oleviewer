// shellcode.h - Equation Editor exploit detection and a small x86 emulator for exploit code.
// The emulator never runs anything on the machine: it interprets a copy of the bytes, inside its
// own memory image, and stops at the first instruction it does not know or the first Windows call.
#pragma once
#include "cfb.h"
#include <string>
#include <vector>

// An MTEF FONT record whose name is far longer than Equation Editor's buffer.
struct EqnExploit {
    bool found = false;
    size_t mtef = 0;            // offset of the MTEF data
    size_t font = 0;            // offset of the FONT record tag
    size_t name = 0, nameLen = 0;
    bool hasRet = false;
    uint32_t ret = 0;           // value written over the saved return address
    std::wstring cve;
    std::wstring command;       // the font name is a command line (returned into EQNEDT32's WinExec call)
    bool winexec = false;       // return address is Equation Editor's call to WinExec (0x00430C12)
};
// 'p' is Equation Native data, with or without its 28-byte EQNOLEFILEHDR.
bool EqnFind(const uint8_t* p, size_t n, EqnExploit& e);
bool EqnLooksValid(const uint8_t* p, size_t n);        // 28-byte header + MTEF stream, or a bare MTEF stream

struct ShellRun {
    std::wstring listing;                      // instructions in the order they first ran, with notes
    std::vector<std::wstring> steps;           // short plain-English story, for findings and the diagram
    std::vector<std::wstring> strings;         // text found in decrypted bytes (ASCII and UTF-16)
    std::vector<std::wstring> apis;            // Windows function names among those strings
    std::wstring stop;                         // why the emulation ended
    Bytes image;                               // the data after the run (decrypted layers in place)
    int layers = 0;                            // decryption loops that changed the code
    size_t decrypted = 0;                      // bytes changed by the code
    int jumps = 0;                             // unconditional jumps followed (jump spaghetti)
};
// Runs the exploit code found in an Equation Native buffer.
void EqnEmulate(const uint8_t* p, size_t n, const EqnExploit& e, ShellRun& out);
// Looks for x86 code in a blob that is not a valid Equation stream: tries every start offset near the
// beginning in the emulator and keeps the one that runs longest through junk jumps / decryption loops.
bool ShellFindEntry(const uint8_t* p, size_t n, EqnExploit& e);
// An exploit found in a document: the item holding the Equation Native data and what the code does.
struct ExploitInfo {
    int node = -1, asmNode = -1, decryptedNode = -1;
    EqnExploit eq;
    ShellRun run;
};
// True when 'v' points into EQNEDT32.EXE (loaded at 0x00400000, no ASLR).
inline bool InEqnedt(uint32_t v) { return v >= 0x00400000 && v < 0x00480000; }
