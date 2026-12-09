// shellcode.cpp - finds the Equation Editor FONT overflow and follows the exploit code in a small
// x86 interpreter. The interpreter only reads and writes its own copy of the bytes; Windows calls are
// never made (they are recorded and given a placeholder result), so nothing can run on this machine.
#define NOMINMAX
#include <windows.h>
#include "shellcode.h"
#include <map>
#include <set>
#include <algorithm>

namespace {

uint16_t U16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
uint32_t U32(const uint8_t* p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

std::wstring Hex(uint32_t v, int w = 0) {
    wchar_t b[24];
    if (w) swprintf(b, 24, L"0x%0*X", w, v); else swprintf(b, 24, L"0x%X", v);
    return b;
}
std::wstring W(const std::string& s) { return std::wstring(s.begin(), s.end()); }

// ------------------------------------------------------------------ decoder
enum Reg { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
const char* kR32[8] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
const char* kR16[8] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };
const char* kR8[8] = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };
const char* kAlu[8] = { "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp" };
const char* kCc[16] = { "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g" };
const char* kSh[8] = { "rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar" };

enum Op {
    O_BAD, O_MOV, O_MOVZX, O_MOVSX, O_LEA, O_ALU, O_TEST, O_INC, O_DEC, O_NOT, O_NEG, O_MUL, O_IMUL1, O_IMUL2, O_IMUL3,
    O_PUSH, O_POP, O_PUSHAD, O_POPAD, O_PUSHFD, O_POPFD, O_XCHG, O_JMP, O_JCC, O_CALL, O_RET, O_LOOP, O_JECXZ, O_SHIFT,
    O_NOP, O_LODS, O_STOS, O_MOVS, O_CLD, O_STD, O_CLC, O_STC, O_CMC, O_FPU, O_FNSTENV, O_CDQ, O_CWDE, O_INT3, O_HLT
};
struct Opnd {
    int k = 0;                       // 0 none, 1 register, 2 memory, 3 immediate
    int reg = 0, base = -1, index = -1, scale = 1;
    uint32_t disp = 0, imm = 0;
};
struct Insn {
    int len = 0, op = O_BAD, sub = 0, size = 4, cc = -1;
    Opnd a, b, c;
    bool rel = false, rep = false, fs = false;
    uint32_t target = 0;             // direct jump/call target (absolute)
    std::string text;
};

bool ModRM(const uint8_t* p, size_t n, size_t& i, int& reg, Opnd& rm) {
    if (i >= n) return false;
    uint8_t m = p[i++];
    int mod = m >> 6, r = m & 7;
    reg = (m >> 3) & 7;
    if (mod == 3) { rm.k = 1; rm.reg = r; return true; }
    rm.k = 2;
    if (r == 4) {
        if (i >= n) return false;
        uint8_t s = p[i++];
        int idx = (s >> 3) & 7, b = s & 7;
        if (idx != 4) { rm.index = idx; rm.scale = 1 << (s >> 6); }
        if (b == 5 && mod == 0) { if (i + 4 > n) return false; rm.disp = U32(p + i); i += 4; }
        else rm.base = b;
    } else if (r == 5 && mod == 0) { if (i + 4 > n) return false; rm.disp = U32(p + i); i += 4; return true; }
    else rm.base = r;
    if (mod == 1) { if (i >= n) return false; rm.disp = (uint32_t)(int32_t)(int8_t)p[i++]; }
    else if (mod == 2) { if (i + 4 > n) return false; rm.disp = U32(p + i); i += 4; }
    return true;
}

std::string OpText(const Opnd& o, int size, bool fs) {
    char b[96];
    if (o.k == 1) return size == 1 ? kR8[o.reg] : size == 2 ? kR16[o.reg] : kR32[o.reg];
    if (o.k == 3) { sprintf_s(b, "0x%X", o.imm); return b; }
    if (o.k != 2) return "";
    std::string s = size == 1 ? "byte [" : size == 2 ? "word [" : "dword [";
    if (fs) s = (size == 1 ? "byte fs:[" : "dword fs:[");
    bool any = false;
    if (o.base >= 0) { s += kR32[o.base]; any = true; }
    if (o.index >= 0) { if (any) s += "+"; s += kR32[o.index]; if (o.scale > 1) { s += "*"; s += char('0' + o.scale); } any = true; }
    if (o.disp || !any) {
        int32_t d = (int32_t)o.disp;
        if (any && d < 0 && d > -0x10000) sprintf_s(b, "-0x%X", -d); else sprintf_s(b, "%s0x%X", any ? "+" : "", o.disp);
        s += b;
    }
    return s + "]";
}

// Decodes one instruction at p (n bytes available); 'at' is its address, for relative jumps.
bool Decode(const uint8_t* p, size_t n, uint32_t at, Insn& x) {
    x = Insn();
    size_t i = 0;
    int osz = 4;
    for (; i < n && i < 4; i++) {
        uint8_t c = p[i];
        if (c == 0x64) x.fs = true;
        else if (c == 0x66) osz = 2;
        else if (c == 0xF3 || c == 0xF2) x.rep = true;
        else if (c == 0x2E || c == 0x3E || c == 0x26 || c == 0x36) {}
        else break;
    }
    if (i >= n) return false;
    uint8_t b = p[i++];
    int reg = 0;
    auto imm8 = [&](uint32_t& v) { if (i >= n) return false; v = (uint32_t)(int32_t)(int8_t)p[i++]; return true; };
    auto immz = [&](uint32_t& v, int sz) {
        if (sz == 1) { if (i >= n) return false; v = p[i++]; return true; }
        if (sz == 2) { if (i + 2 > n) return false; v = U16(p + i); i += 2; return true; }
        if (i + 4 > n) return false; v = U32(p + i); i += 4; return true;
    };
    x.size = osz;
    if (b < 0x40 && (b & 7) < 6) {                                  // ALU
        x.op = (b >> 3) == 7 ? O_ALU : O_ALU; x.sub = b >> 3;
        int f = b & 7;
        if (f < 4) {
            x.size = (f & 1) ? osz : 1;
            Opnd rm; if (!ModRM(p, n, i, reg, rm)) return false;
            Opnd r; r.k = 1; r.reg = reg;
            if (f < 2) { x.a = rm; x.b = r; } else { x.a = r; x.b = rm; }
        } else {
            x.size = f == 4 ? 1 : osz;
            x.a.k = 1; x.a.reg = EAX; x.b.k = 3;
            if (!immz(x.b.imm, x.size)) return false;
        }
    } else if (b >= 0x40 && b <= 0x4F) { x.op = b < 0x48 ? O_INC : O_DEC; x.a.k = 1; x.a.reg = b & 7; }
    else if (b >= 0x50 && b <= 0x57) { x.op = O_PUSH; x.a.k = 1; x.a.reg = b & 7; x.size = 4; }
    else if (b >= 0x58 && b <= 0x5F) { x.op = O_POP; x.a.k = 1; x.a.reg = b & 7; x.size = 4; }
    else if (b == 0x60) x.op = O_PUSHAD;
    else if (b == 0x61) x.op = O_POPAD;
    else if (b == 0x68 || b == 0x6A) { x.op = O_PUSH; x.a.k = 3; x.size = 4; if (b == 0x68 ? !immz(x.a.imm, 4) : !imm8(x.a.imm)) return false; }
    else if (b == 0x69 || b == 0x6B) {
        x.op = O_IMUL3; Opnd rm; if (!ModRM(p, n, i, reg, rm)) return false;
        x.a.k = 1; x.a.reg = reg; x.b = rm; x.c.k = 3;
        if (b == 0x69 ? !immz(x.c.imm, osz) : !imm8(x.c.imm)) return false;
    }
    else if (b >= 0x70 && b <= 0x7F) { x.op = O_JCC; x.cc = b & 15; uint32_t d; if (!imm8(d)) return false; x.rel = true; x.target = at + (uint32_t)i + d; }
    else if (b >= 0x80 && b <= 0x83) {
        x.op = O_ALU; x.size = b == 0x80 || b == 0x82 ? 1 : osz;
        if (!ModRM(p, n, i, reg, x.a)) return false;
        x.sub = reg; x.b.k = 3;
        if (b == 0x83 ? !imm8(x.b.imm) : !immz(x.b.imm, x.size)) return false;
    }
    else if (b == 0x84 || b == 0x85 || b == 0x86 || b == 0x87) {
        x.op = b < 0x86 ? O_TEST : O_XCHG; x.size = (b & 1) ? osz : 1;
        if (!ModRM(p, n, i, reg, x.a)) return false;
        x.b.k = 1; x.b.reg = reg;
    }
    else if (b >= 0x88 && b <= 0x8B) {
        x.op = O_MOV; x.size = (b & 1) ? osz : 1;
        Opnd rm; if (!ModRM(p, n, i, reg, rm)) return false;
        Opnd r; r.k = 1; r.reg = reg;
        if (b < 0x8A) { x.a = rm; x.b = r; } else { x.a = r; x.b = rm; }
    }
    else if (b == 0x8D) { x.op = O_LEA; if (!ModRM(p, n, i, reg, x.b) || x.b.k != 2) return false; x.a.k = 1; x.a.reg = reg; }
    else if (b == 0x8F) { x.op = O_POP; if (!ModRM(p, n, i, reg, x.a)) return false; }
    else if (b == 0x90) x.op = O_NOP;
    else if (b >= 0x91 && b <= 0x97) { x.op = O_XCHG; x.a.k = 1; x.a.reg = EAX; x.b.k = 1; x.b.reg = b & 7; }
    else if (b == 0x98) x.op = O_CWDE;
    else if (b == 0x99) x.op = O_CDQ;
    else if (b == 0x9C) x.op = O_PUSHFD;
    else if (b == 0x9D) x.op = O_POPFD;
    else if (b == 0xA1 || b == 0xA3) {
        x.op = O_MOV; Opnd m; m.k = 2; if (!immz(m.disp, 4)) return false;
        Opnd r; r.k = 1; r.reg = EAX;
        if (b == 0xA1) { x.a = r; x.b = m; } else { x.a = m; x.b = r; }
    }
    else if (b == 0xA4 || b == 0xA5) { x.op = O_MOVS; x.size = b == 0xA4 ? 1 : osz; }
    else if (b == 0xA8 || b == 0xA9) { x.op = O_TEST; x.size = b == 0xA8 ? 1 : osz; x.a.k = 1; x.a.reg = EAX; x.b.k = 3; if (!immz(x.b.imm, x.size)) return false; }
    else if (b == 0xAA || b == 0xAB) { x.op = O_STOS; x.size = b == 0xAA ? 1 : osz; }
    else if (b == 0xAC || b == 0xAD) { x.op = O_LODS; x.size = b == 0xAC ? 1 : osz; }
    else if (b >= 0xB0 && b <= 0xBF) { x.op = O_MOV; x.size = b < 0xB8 ? 1 : osz; x.a.k = 1; x.a.reg = b & 7; x.b.k = 3; if (!immz(x.b.imm, x.size)) return false; }
    else if (b == 0xC0 || b == 0xC1 || (b >= 0xD0 && b <= 0xD3)) {
        x.op = O_SHIFT; x.size = (b & 1) ? osz : 1;
        if (!ModRM(p, n, i, reg, x.a)) return false;
        x.sub = reg;
        if (b <= 0xC1) { x.b.k = 3; if (i >= n) return false; x.b.imm = p[i++]; }
        else if (b <= 0xD1) { x.b.k = 3; x.b.imm = 1; }
        else { x.b.k = 1; x.b.reg = ECX; }
    }
    else if (b == 0xC2 || b == 0xC3) { x.op = O_RET; if (b == 0xC2) { if (i + 2 > n) return false; x.a.k = 3; x.a.imm = U16(p + i); i += 2; } }
    else if (b == 0xC6 || b == 0xC7) { x.op = O_MOV; x.size = b == 0xC6 ? 1 : osz; if (!ModRM(p, n, i, reg, x.a)) return false; x.b.k = 3; if (!immz(x.b.imm, x.size)) return false; }
    else if (b == 0xCC) x.op = O_INT3;
    else if (b >= 0xD8 && b <= 0xDF) {                                // x87: only tracked for the fnstenv GetPC trick
        Opnd rm; if (!ModRM(p, n, i, reg, rm)) return false;
        x.op = (b == 0xD9 && rm.k == 2 && reg == 6) ? O_FNSTENV : O_FPU;
        x.a = rm;
    }
    else if (b == 0xE2 || b == 0xE3) { x.op = b == 0xE2 ? O_LOOP : O_JECXZ; uint32_t d; if (!imm8(d)) return false; x.rel = true; x.target = at + (uint32_t)i + d; }
    else if (b == 0xE8 || b == 0xE9) { x.op = b == 0xE8 ? O_CALL : O_JMP; uint32_t d; if (!immz(d, 4)) return false; x.rel = true; x.target = at + (uint32_t)i + d; }
    else if (b == 0xEB) { x.op = O_JMP; uint32_t d; if (!imm8(d)) return false; x.rel = true; x.target = at + (uint32_t)i + d; }
    else if (b == 0xF4) x.op = O_HLT;
    else if (b == 0xF5) x.op = O_CMC;
    else if (b == 0xF6 || b == 0xF7) {
        x.size = b == 0xF6 ? 1 : osz;
        if (!ModRM(p, n, i, reg, x.a)) return false;
        if (reg <= 1) { x.op = O_TEST; x.b.k = 3; if (!immz(x.b.imm, x.size)) return false; }
        else if (reg == 2) x.op = O_NOT;
        else if (reg == 3) x.op = O_NEG;
        else if (reg == 4) x.op = O_MUL;
        else if (reg == 5) x.op = O_IMUL1;
        else return false;
    }
    else if (b == 0xF8) x.op = O_CLC;
    else if (b == 0xF9) x.op = O_STC;
    else if (b == 0xFC) x.op = O_CLD;
    else if (b == 0xFD) x.op = O_STD;
    else if (b == 0xFE || b == 0xFF) {
        x.size = b == 0xFE ? 1 : osz;
        if (!ModRM(p, n, i, reg, x.a)) return false;
        if (reg == 0) x.op = O_INC;
        else if (reg == 1) x.op = O_DEC;
        else if (b == 0xFF && reg == 2) { x.op = O_CALL; x.size = 4; }
        else if (b == 0xFF && reg == 4) { x.op = O_JMP; x.size = 4; }
        else if (b == 0xFF && reg == 6) { x.op = O_PUSH; x.size = 4; }
        else return false;
    }
    else if (b == 0x0F) {
        if (i >= n) return false;
        uint8_t c = p[i++];
        if (c >= 0x80 && c <= 0x8F) { x.op = O_JCC; x.cc = c & 15; uint32_t d; if (!immz(d, 4)) return false; x.rel = true; x.target = at + (uint32_t)i + d; }
        else if (c == 0xAF) { x.op = O_IMUL2; if (!ModRM(p, n, i, reg, x.b)) return false; x.a.k = 1; x.a.reg = reg; }
        else if (c == 0xB6 || c == 0xB7 || c == 0xBE || c == 0xBF) {
            x.op = c < 0xB8 ? O_MOVZX : O_MOVSX; x.sub = (c & 1) ? 2 : 1;
            if (!ModRM(p, n, i, reg, x.b)) return false;
            x.a.k = 1; x.a.reg = reg;
        }
        else if (c == 0x1F) { x.op = O_NOP; Opnd rm; if (!ModRM(p, n, i, reg, rm)) return false; }
        else return false;
    }
    else return false;
    x.len = (int)i;

    // text
    char t[160];
    std::string m;
    switch (x.op) {
    case O_ALU: m = kAlu[x.sub]; break;
    case O_SHIFT: m = kSh[x.sub]; break;
    case O_JCC: m = std::string("j") + kCc[x.cc]; break;
    case O_MOV: m = "mov"; break; case O_MOVZX: m = "movzx"; break; case O_MOVSX: m = "movsx"; break; case O_LEA: m = "lea"; break;
    case O_TEST: m = "test"; break; case O_INC: m = "inc"; break; case O_DEC: m = "dec"; break; case O_NOT: m = "not"; break;
    case O_NEG: m = "neg"; break; case O_MUL: m = "mul"; break; case O_IMUL1: case O_IMUL2: case O_IMUL3: m = "imul"; break;
    case O_PUSH: m = "push"; break; case O_POP: m = "pop"; break; case O_PUSHAD: m = "pushad"; break; case O_POPAD: m = "popad"; break;
    case O_PUSHFD: m = "pushfd"; break; case O_POPFD: m = "popfd"; break; case O_XCHG: m = "xchg"; break; case O_JMP: m = "jmp"; break;
    case O_CALL: m = "call"; break; case O_RET: m = "ret"; break; case O_LOOP: m = "loop"; break; case O_JECXZ: m = "jecxz"; break;
    case O_NOP: m = "nop"; break; case O_LODS: m = x.size == 1 ? "lodsb" : "lodsd"; break; case O_STOS: m = x.size == 1 ? "stosb" : "stosd"; break;
    case O_MOVS: m = x.size == 1 ? "movsb" : "movsd"; break; case O_CLD: m = "cld"; break; case O_STD: m = "std"; break;
    case O_CLC: m = "clc"; break; case O_STC: m = "stc"; break; case O_CMC: m = "cmc"; break; case O_FPU: m = "(x87 instruction)"; break;
    case O_FNSTENV: m = "fnstenv"; break; case O_CDQ: m = "cdq"; break; case O_CWDE: m = "cwde"; break; case O_INT3: m = "int3"; break;
    case O_HLT: m = "hlt"; break;
    }
    if (x.rep) m = "rep " + m;
    std::string ops;
    if (x.rel) { sprintf_s(t, "0x%04X", x.target); ops = t; }
    else {
        int sa = x.size, sb = x.size;
        if (x.op == O_MOVZX || x.op == O_MOVSX) { sa = 4; sb = x.sub; }
        if (x.op == O_SHIFT && x.b.k == 1) sb = 1;
        if (x.op == O_LEA) sb = 4;
        if (x.a.k) ops = OpText(x.a, sa, x.fs && x.a.k == 2);
        if (x.b.k) ops += ", " + (x.op == O_LEA ? OpText(x.b, 4, false).substr(6) : OpText(x.b, sb, x.fs && x.b.k == 2));
        if (x.c.k) ops += ", " + OpText(x.c, 4, false);
    }
    x.text = ops.empty() ? m : m + " " + ops;
    return true;
}

// ------------------------------------------------------------------ emulator
const uint32_t kBase = 0x10000000, kStack = 0x20000000, kStackSize = 0x10000;

struct V { uint32_t v = 0; int sym = 0; };           // sym > 0: symbol 'sym' + v (a value the emulator cannot know)

class Emu {
public:
    std::vector<uint8_t> mem, stack;
    std::vector<uint8_t> written;
    std::vector<std::wstring> sym{ L"" };            // symbol descriptions
    std::map<uint32_t, int> symAt;                   // outside address -> symbol of the value read there
    V r[8];
    bool cf = false, zf = false, sf = false, of = false, pf = false, df = false, flagsKnown = true;
    uint32_t eip = 0, fpuEip = 0;
    std::wstring stop;
    ShellRun& out;
    struct Line { uint32_t at; std::wstring text, note; };
    std::vector<Line> lines;
    std::map<uint32_t, size_t> lineOf;
    std::map<uint32_t, long> count;
    bool inLayer = false;

    Emu(const uint8_t* p, size_t n, ShellRun& o) : mem(p, p + n), stack(kStackSize), written(n), out(o) {
        r[ESP].v = kStack + kStackSize - 0x1000;
    }
    std::wstring Desc(const V& v) const {
        if (v.sym) return sym[v.sym] + (v.v ? L" + " + Hex(v.v) : L"");
        if (v.v >= kBase && v.v <= kBase + mem.size()) return L"data+" + Hex(v.v - kBase, 4);
        if (InEqnedt(v.v)) return Hex(v.v, 8) + L" (in EQNEDT32.EXE)";
        return Hex(v.v);
    }
    int NewSym(const std::wstring& d) {
        if (sym.size() > 20000) { static const std::wstring u = L"an unknown value"; if (sym.back() != u) sym.push_back(u); return (int)sym.size() - 1; }
        sym.push_back(d); return (int)sym.size() - 1;
    }
    void Step(const std::wstring& s) {
        if (std::find(out.steps.begin(), out.steps.end(), s) == out.steps.end() && out.steps.size() < 24) out.steps.push_back(s);
    }
    void Note(const std::wstring& s) {
        auto l = lineOf.find(eip);
        if (l != lineOf.end() && lines[l->second].note.empty()) lines[l->second].note = s;
    }

    uint8_t* Ptr(uint32_t a, int size) {
        if (a >= kBase && a - kBase + size <= mem.size()) return &mem[a - kBase];
        if (a >= kStack && a - kStack + size <= kStackSize) return &stack[a - kStack];
        return nullptr;
    }
    uint32_t Mask(int size) const { return size == 1 ? 0xFF : size == 2 ? 0xFFFF : 0xFFFFFFFF; }

    V Addr(const Opnd& o) {
        V a; a.v = o.disp;
        if (o.base >= 0) { if (r[o.base].sym) a.sym = r[o.base].sym; a.v += r[o.base].v; }
        if (o.index >= 0) { if (r[o.index].sym) a.sym = a.sym ? -1 : r[o.index].sym; a.v += r[o.index].v * o.scale; }
        if (a.sym < 0) { a.sym = NewSym(L"an unknown address"); a.v = 0; }
        return a;
    }
    V Load(const V& a, int size) {
        V v;
        if (!a.sym) {
            if (uint8_t* p = Ptr(a.v, size)) { v.v = size == 1 ? p[0] : size == 2 ? U16(p) : U32(p); return v; }
            auto s = symAt.find(a.v);
            if (s != symAt.end()) { v.sym = s->second; return v; }
            v.sym = symAt[a.v] = NewSym(L"the value stored at " + Desc(a));
            if (InEqnedt(a.v)) Step(L"Reads a pointer stored at " + Hex(a.v, 8) + L" inside EQNEDT32.EXE (Equation Editor loads at a fixed address)");
            return v;
        }
        v.sym = NewSym(L"the value stored at " + Desc(a));
        return v;
    }
    void Store(const V& a, int size, const V& v) {
        if (a.sym) return;
        uint8_t* p = Ptr(a.v, size);
        if (!p) return;
        uint32_t x = v.sym ? 0 : v.v;
        for (int k = 0; k < size; k++) p[k] = (uint8_t)(x >> (8 * k));
        if (a.v >= kBase && a.v - kBase < mem.size())
            for (int k = 0; k < size; k++) if (!written[a.v - kBase + k]) { written[a.v - kBase + k] = 1; out.decrypted++; }
    }
    V Get(const Opnd& o, int size) {
        V v;
        if (o.k == 3) { v.v = o.imm & Mask(size); return v; }
        if (o.k == 1) {
            if (size == 4) return r[o.reg];
            if (size == 2) { v = r[o.reg]; v.v &= 0xFFFF; return v; }
            const V& R = r[o.reg & 3];
            if (R.sym) { v.sym = NewSym(L"part of " + Desc(R)); return v; }
            v.v = (o.reg < 4 ? R.v : R.v >> 8) & 0xFF;
            return v;
        }
        return Load(Addr(o), size);
    }
    void Set(const Opnd& o, int size, V v) {
        if (o.k == 1) {
            if (size == 4) { r[o.reg] = v; return; }
            if (size == 2) { if (r[o.reg].sym || v.sym) { r[o.reg].sym = v.sym ? v.sym : r[o.reg].sym; return; } r[o.reg].v = (r[o.reg].v & 0xFFFF0000) | (v.v & 0xFFFF); return; }
            V& R = r[o.reg & 3];
            if (R.sym || v.sym) { R.sym = NewSym(L"a partly unknown value"); return; }
            if (o.reg < 4) R.v = (R.v & 0xFFFFFF00) | (v.v & 0xFF); else R.v = (R.v & 0xFFFF00FF) | ((v.v & 0xFF) << 8);
            return;
        }
        if (o.k == 2) Store(Addr(o), size, v);
    }
    void Push(const V& v) { r[ESP].v -= 4; Store(r[ESP], 4, v); }
    V Pop() { V v = Load(r[ESP], 4); r[ESP].v += 4; return v; }

    void Flags(uint32_t res, int size) {
        uint32_t m = Mask(size);
        res &= m;
        zf = res == 0; sf = (res >> (size * 8 - 1)) & 1;
        int bits = 0; for (int k = 0; k < 8; k++) bits += (res >> k) & 1;
        pf = !(bits & 1);
        flagsKnown = true;
    }
    bool Cond(int cc) {
        bool t;
        switch (cc >> 1) {
        case 0: t = of; break; case 1: t = cf; break; case 2: t = zf; break; case 3: t = cf || zf; break;
        case 4: t = sf; break; case 5: t = pf; break; case 6: t = sf != of; break; default: t = zf || sf != of; break;
        }
        return (cc & 1) ? !t : t;
    }

    V Alu(int op, V a, V b, int size, bool& keep) {
        keep = op != 7;
        uint32_t m = Mask(size), sbit = 1u << (size * 8 - 1);
        V res;
        if (a.sym || b.sym) {
            flagsKnown = false;
            if ((op == 0 || op == 5) && !(a.sym && b.sym) && size == 4) {      // symbol +/- number stays readable
                res = a.sym ? a : b;
                uint32_t k = a.sym ? b.v : a.v;
                res.v = op == 0 ? res.v + k : (a.sym ? res.v - k : 0);
                if (op == 5 && !a.sym) res.sym = NewSym(L"an unknown value");
                return res;
            }
            if ((op == 6 || op == 5) && a.sym == b.sym && a.v == b.v && a.sym) { res.v = 0; Flags(0, size); cf = of = false; return res; }
            res.sym = NewSym(L"an unknown value");
            return res;
        }
        uint32_t x = a.v & m, y = b.v & m, z = 0;
        uint64_t wide;
        switch (op) {
        case 0: z = x + y; wide = (uint64_t)x + y; cf = wide > m; of = ((~(x ^ y)) & (x ^ z) & sbit) != 0; break;
        case 2: { uint32_t c = cf; z = x + y + c; wide = (uint64_t)x + y + c; cf = wide > m; of = ((~(x ^ y)) & (x ^ z) & sbit) != 0; break; }
        case 3: { uint32_t c = cf; z = x - y - c; cf = (uint64_t)y + c > x; of = ((x ^ y) & (x ^ z) & sbit) != 0; break; }
        case 5: case 7: z = x - y; cf = y > x; of = ((x ^ y) & (x ^ z) & sbit) != 0; break;
        case 1: z = x | y; cf = of = false; break;
        case 4: z = x & y; cf = of = false; break;
        case 6: z = x ^ y; cf = of = false; break;
        }
        Flags(z, size);
        res.v = z & m;
        return res;
    }

    void Line_(const Insn& x) {
        if (lineOf.count(eip)) return;
        if (lines.size() >= 700) return;
        lineOf[eip] = lines.size();
        lines.push_back({ eip, W(x.text), L"" });
    }

    // Runs until a stop condition; returns the number of steps.
    void Run(uint32_t start, long budget) {
        eip = start;
        while (budget-- > 0) {
            if (!(eip >= kBase && eip < kBase + mem.size())) { stop = L"Execution left the object's data (at " + Desc(V{ eip, 0 }) + L")"; return; }
            size_t off = eip - kBase;
            bool fresh = written[off] != 0;
            if (fresh && !inLayer) {
                inLayer = true; out.layers++;
                if (lines.size() < 700) { lines.push_back({ 0xFFFFFFFF, L"", L"" }); }
                Step(L"Runs the code that its loop just decrypted (layer " + std::to_wstring(out.layers + 1) + L")");
            } else if (!fresh && inLayer) inLayer = false;
            Insn x;
            if (!Decode(&mem[off], mem.size() - off, eip - kBase, x)) {
                stop = L"Instruction not supported by the emulator at data+" + Hex((uint32_t)off, 4);
                return;
            }
            x.target += kBase;
            if (x.fs) {
                Line_(x);
                Note(L"reads Windows' process block - the usual way exploit code finds Windows functions itself");
                Step(L"Finds Windows functions by itself (reads the process block through fs:)");
                stop = L"The code reads Windows process data (fs:) to look up functions; emulation ends here";
                return;
            }
            count[eip]++;
            Line_(x);
            uint32_t next = eip + x.len;
            int sz = x.size;
            V a, b;
            bool keep;
            switch (x.op) {
            case O_NOP: case O_FPU: case O_CLD: break;
            case O_STD: df = true; break;
            case O_CLC: cf = false; break; case O_STC: cf = true; break; case O_CMC: cf = !cf; break;
            case O_MOV: Set(x.a, sz, Get(x.b, sz)); break;
            case O_MOVZX: case O_MOVSX: {
                V v = Get(x.b, x.sub);
                if (!v.sym && x.op == O_MOVSX) v.v = x.sub == 1 ? (uint32_t)(int32_t)(int8_t)v.v : (uint32_t)(int32_t)(int16_t)v.v;
                Set(x.a, 4, v); break;
            }
            case O_LEA: Set(x.a, 4, Addr(x.b)); break;
            case O_ALU: { V res = Alu(x.sub, Get(x.a, sz), Get(x.b, sz), sz, keep); if (keep) Set(x.a, sz, res); break; }
            case O_TEST: { Alu(4, Get(x.a, sz), Get(x.b, sz), sz, keep); break; }
            case O_INC: case O_DEC: {
                bool c = cf; V one; one.v = 1;
                V res = Alu(x.op == O_INC ? 0 : 5, Get(x.a, sz), one, sz, keep);
                cf = c; Set(x.a, sz, res); break;
            }
            case O_NOT: { a = Get(x.a, sz); if (a.sym) { a.sym = NewSym(L"an unknown value"); a.v = 0; } else a.v = ~a.v & Mask(sz); Set(x.a, sz, a); break; }
            case O_NEG: { V zero; V res = Alu(5, zero, Get(x.a, sz), sz, keep); Set(x.a, sz, res); break; }
            case O_IMUL2: case O_IMUL3: {
                a = x.op == O_IMUL2 ? Get(x.a, sz) : Get(x.b, sz);
                b = x.op == O_IMUL2 ? Get(x.b, sz) : Get(x.c, sz);
                V res;
                if (a.sym || b.sym) { res.sym = NewSym(L"an unknown value"); flagsKnown = false; }
                else { int64_t w = (int64_t)(int32_t)a.v * (int32_t)b.v; res.v = (uint32_t)w; cf = of = w != (int32_t)res.v; Flags(res.v, 4); }
                Set(x.a, 4, res); break;
            }
            case O_MUL: case O_IMUL1: {
                a = r[EAX]; b = Get(x.a, sz);
                if (sz != 4 || a.sym || b.sym) { r[EAX].sym = NewSym(L"an unknown value"); r[EDX].sym = NewSym(L"an unknown value"); break; }
                uint64_t w = x.op == O_MUL ? (uint64_t)a.v * b.v : (uint64_t)((int64_t)(int32_t)a.v * (int32_t)b.v);
                r[EAX].v = (uint32_t)w; r[EDX].v = (uint32_t)(w >> 32); r[EDX].sym = 0; break;
            }
            case O_SHIFT: {
                a = Get(x.a, sz); b = Get(x.b, 1);
                if (a.sym || b.sym) { a.sym = NewSym(L"an unknown value"); Set(x.a, sz, a); flagsKnown = false; break; }
                int bits = sz * 8, c = b.v & 31;
                uint32_t m = Mask(sz), v = a.v & m;
                if (!c) break;
                switch (x.sub) {
                case 0: c %= bits; v = ((v << c) | (v >> (bits - c))) & m; cf = v & 1; break;
                case 1: c %= bits; v = ((v >> c) | (v << (bits - c))) & m; cf = (v >> (bits - 1)) & 1; break;
                case 4: case 6: cf = c <= bits && ((v >> (bits - c)) & 1); v = (c >= 32 ? 0 : v << c) & m; Flags(v, sz); break;
                case 5: cf = (v >> (c - 1)) & 1; v = v >> c; Flags(v, sz); break;
                case 7: { int32_t s = sz == 1 ? (int8_t)v : sz == 2 ? (int16_t)v : (int32_t)v; cf = (s >> (c - 1)) & 1; v = (uint32_t)(s >> c) & m; Flags(v, sz); break; }
                default: stop = L"Rotate-through-carry is not supported"; return;
                }
                a.v = v; Set(x.a, sz, a); break;
            }
            case O_PUSH: Push(Get(x.a, 4)); break;
            case O_POP: {
                V v = Pop();
                Set(x.a, 4, v);
                if (x.a.k == 1 && !v.sym && v.v >= kBase && v.v < kBase + mem.size() && count[eip] == 1)
                    Note(std::wstring(kR32[x.a.reg], kR32[x.a.reg] + 3) + L" = data+" + Hex(v.v - kBase, 4) + L" (the code finds its own address)");
                break;
            }
            case O_PUSHAD: { V t = r[ESP]; for (int k = 0; k < 8; k++) Push(k == ESP ? t : r[k]); break; }
            case O_POPAD: { for (int k = 7; k >= 0; k--) { V v = Pop(); if (k != ESP) r[k] = v; } break; }
            case O_PUSHFD: { V f; f.v = (cf ? 1 : 0) | (pf ? 4 : 0) | (zf ? 0x40 : 0) | (sf ? 0x80 : 0) | (df ? 0x400 : 0) | (of ? 0x800 : 0) | 2; Push(f); break; }
            case O_POPFD: { V f = Pop(); if (!f.sym) { cf = f.v & 1; pf = (f.v >> 2) & 1; zf = (f.v >> 6) & 1; sf = (f.v >> 7) & 1; df = (f.v >> 10) & 1; of = (f.v >> 11) & 1; } break; }
            case O_XCHG: { a = Get(x.a, sz); b = Get(x.b, sz); Set(x.a, sz, b); Set(x.b, sz, a); break; }
            case O_CDQ: if (r[EAX].sym) r[EDX].sym = NewSym(L"an unknown value"); else { r[EDX].sym = 0; r[EDX].v = (r[EAX].v & 0x80000000) ? 0xFFFFFFFF : 0; } break;
            case O_CWDE: if (!r[EAX].sym) r[EAX].v = (uint32_t)(int32_t)(int16_t)r[EAX].v; break;
            case O_LODS: case O_STOS: case O_MOVS: {
                long reps = 1;
                if (x.rep) { if (r[ECX].sym) { stop = L"A string copy with an unknown length"; return; } reps = (long)std::min<uint32_t>(r[ECX].v, 0x100000); }
                for (long k = 0; k < reps; k++) {
                    if (x.op == O_LODS) { V v = Load(r[ESI], sz); Opnd ax; ax.k = 1; ax.reg = EAX; Set(ax, sz, v); r[ESI].v += df ? -sz : sz; }
                    else if (x.op == O_STOS) { Opnd ax; ax.k = 1; ax.reg = EAX; Store(r[EDI], sz, Get(ax, sz)); r[EDI].v += df ? -sz : sz; }
                    else { Store(r[EDI], sz, Load(r[ESI], sz)); r[ESI].v += df ? -sz : sz; r[EDI].v += df ? -sz : sz; }
                }
                if (x.rep) r[ECX].v = 0;
                budget -= reps / 4;
                break;
            }
            case O_FNSTENV: {
                V ad = Addr(x.a);
                V e; e.v = fpuEip;
                V at; at.v = ad.v + 12; at.sym = ad.sym;
                Store(at, 4, e);
                Note(L"stores the address of the last x87 instruction - a trick to find its own address");
                break;
            }
            case O_INT3: case O_HLT: stop = L"The code stops (int3/hlt) at data+" + Hex(eip - kBase, 4); return;
            case O_JMP: {
                if (x.rel) { out.jumps++; next = x.target; break; }
                V t = Get(x.a, 4);
                if (!t.sym && t.v >= kBase && t.v < kBase + mem.size()) { next = t.v; break; }
                if (t.sym && t.v < mem.size()) {
                    std::wstring d = Desc(t);
                    Note(L"jumps to " + d + L" - assumed to be the object's data in memory, so offset " + Hex(t.v, 4) + L" of the data");
                    Step(L"Jumps to offset " + Hex(t.v) + L" of the object's data in memory (found through the call above)");
                    next = kBase + t.v; break;
                }
                stop = L"Jumps to " + Desc(t) + L", outside the data";
                return;
            }
            case O_JCC: if (!flagsKnown) { stop = L"A branch depends on a value the emulator cannot know"; return; } if (Cond(x.cc)) next = x.target; break;
            case O_LOOP: if (r[ECX].sym) { stop = L"A loop counter the emulator cannot know"; return; } r[ECX].v--; if (r[ECX].v) next = x.target; break;
            case O_JECXZ: if (r[ECX].sym) { stop = L"A loop counter the emulator cannot know"; return; } if (!r[ECX].v) next = x.target; break;
            case O_CALL: {
                V ret; ret.v = next;
                if (x.rel) { Push(ret); next = x.target; break; }
                V t = Get(x.a, 4);
                if (!t.sym && t.v >= kBase && t.v < kBase + mem.size()) { Push(ret); next = t.v; break; }
                std::wstring d = Desc(t);
                Note(L"calls " + d);
                Step(L"Calls the Windows function whose address is " + d);
                r[EAX].sym = NewSym(L"the result of that call"); r[EAX].v = 0;
                flagsKnown = false;
                break;
            }
            case O_RET: {
                V t = Pop();
                if (x.a.k == 3) r[ESP].v += x.a.imm;
                if (!t.sym && t.v >= kBase && t.v < kBase + mem.size()) { next = t.v; break; }
                stop = L"Returns to " + Desc(t);
                return;
            }
            default: stop = L"Instruction not supported by the emulator"; return;
            }
            if (x.op == O_FPU) fpuEip = eip;
            // note the first value of a register computed from numbers, when it is an address worth knowing
            if (count[eip] == 1 && x.a.k == 1 && sz == 4 && (x.op == O_LEA || x.op == O_MOV || (x.op == O_ALU && x.sub != 7))) {
                const V& v = r[x.a.reg];
                std::wstring nm(kR32[x.a.reg], kR32[x.a.reg] + 3);
                if (v.sym && v.v < 0x10000) Note(nm + L" = " + Desc(v));
                else if (!v.sym && (InEqnedt(v.v) || (v.v >= kBase && v.v <= kBase + mem.size()))) Note(nm + L" = " + Desc(v));
            }
            eip = next;
        }
        stop = L"Step limit reached";
    }
};

bool IsApi(const std::wstring& s) {
    static const wchar_t* k[] = { L"LoadLibrary", L"GetProcAddress", L"URLDownloadToFile", L"ShellExecute", L"WinExec", L"CreateProcess",
        L"ExpandEnvironmentStrings", L"ExitProcess", L"ExitThread", L"VirtualAlloc", L"VirtualProtect", L"WriteFile", L"CreateFile",
        L"InternetOpen", L"InternetReadFile", L"InternetConnect", L"HttpOpenRequest", L"HttpSendRequest", L"GetTempPath", L"WriteProcessMemory",
        L"CreateRemoteThread", L"CreateThread", L"RtlMoveMemory", L"MoveFile", L"CopyFile", L"DeleteFile", L"RegSetValue", L"RegCreateKey",
        L"GetModuleHandle", L"Sleep", L"WinHttpOpen", L"WinHttpSendRequest", L"CoCreateInstance", nullptr };
    for (int i = 0; k[i]; i++) if (!s.compare(0, wcslen(k[i]), k[i]) && s.size() <= wcslen(k[i]) + 2) return true;
    return false;
}

} // namespace

bool EqnLooksValid(const uint8_t* p, size_t n) {
    auto mtef = [&](size_t s) { return n >= s + 5 && (p[s] == 3 || p[s] == 5) && p[s + 1] <= 1 && p[s + 2] <= 1; };
    return (n > 0x22 && U16(p) == 0x1C && mtef(0x1C)) || mtef(0);
}

bool EqnFind(const uint8_t* p, size_t n, EqnExploit& e) {
    e = EqnExploit();
    size_t starts[2] = { (n > 0x22 && U16(p) == 0x1C) ? (size_t)0x1C : (size_t)-1, 0 };
    for (size_t st : starts) {
        if (st == (size_t)-1) continue;
        size_t lim = std::min(n, st + 0x60);
        for (size_t i = st + 1; i + 3 < lim; i++) {
            if (p[i] != 0x08) continue;
            uint8_t prev = p[i - 1];
            if (!(prev == 0x01 || prev == 0x0A || prev == 0x00 || i == st + 5)) continue;
            size_t name = i + 3, len = 0;
            while (name + len < n && p[name + len] && len < 0x400) len++;
            if (len < 0x28) continue;
            e.found = true; e.mtef = st; e.font = i; e.name = name; e.nameLen = len;
            if (len < 0x60) {
                e.cve = L"CVE-2017-11882";
                if (name + 0x2F < n || (name + 0x2E < n && len == 0x2F)) {
                    e.hasRet = true;
                    e.ret = p[name + 0x2C] | p[name + 0x2D] << 8 | p[name + 0x2E] << 16 | (uint32_t)(name + 0x2F < n && len > 0x2F ? p[name + 0x2F] : 0) << 24;
                }
            } else e.cve = L"CVE-2018-0802";
            e.winexec = e.hasRet && e.ret == 0x00430C12;
            // a printable font name is a command line handed to WinExec
            size_t m = std::min<size_t>(len, 0x2C), printable = 0;
            for (size_t k = 0; k < m; k++) if (p[name + k] >= 32 && p[name + k] < 127) printable++;
            if (printable * 10 >= m * 9 || e.winexec) {
                std::string s((const char*)p + name, m);
                size_t dbl = s.find("  ");
                if (dbl != std::string::npos) s.resize(dbl);
                while (!s.empty() && (s.back() == ' ' || (unsigned char)s.back() < 32)) s.pop_back();
                bool ok = printable * 10 >= m * 9 && s.size() >= 4;
                if (ok) e.command.assign(s.begin(), s.end());
            }
            return true;
        }
    }
    return false;
}

bool ShellFindEntry(const uint8_t* p, size_t n, EqnExploit& e) {
    e = EqnExploit();
    if (n < 64) return false;
    size_t lim = std::min<size_t>(n, 0x400);
    long best = 0; size_t bestAt = 0;
    for (size_t i = 0; i < lim; i++) {
        ShellRun tmp;
        Emu em(p, n, tmp);
        em.Run(kBase + (uint32_t)i, 20000);
        long score = (long)em.lines.size() + (long)tmp.jumps * 2 + (long)tmp.layers * 50 + (tmp.decrypted ? 100 : 0);
        bool tell = tmp.jumps >= 3 || tmp.decrypted || tmp.layers;
        if (tell && em.lines.size() >= 20 && score > best) { best = score; bestAt = i; }
    }
    if (!best) return false;
    e.found = true; e.mtef = 0; e.font = 0; e.name = bestAt; e.nameLen = n - bestAt;
    e.cve = L"x86 code";
    return true;
}

void EqnEmulate(const uint8_t* p, size_t n, const EqnExploit& e, ShellRun& out) {
    out = ShellRun();
    if (!e.found || e.name >= n) return;
    if (!e.command.empty()) {                   // no code to follow: the font name is the command itself
        out.steps.push_back(L"Overwrites the saved return address with " + Hex(e.ret, 8) +
                            (e.winexec ? L", Equation Editor's own call to WinExec" : L"") + L", so the font name is run as a command");
        out.steps.push_back(L"Runs: " + e.command);
        out.stop = L"No code to emulate: the font name is a command line";
        out.listing = L"; Equation Editor FONT record (" + e.cve + L"): the font name is a command line, not code.\r\n";
        wchar_t b[160];
        swprintf(b, 160, L"; FONT record at offset 0x%04X, name at 0x%04X, %u bytes.\r\n", (unsigned)e.font, (unsigned)e.name, (unsigned)e.nameLen);
        out.listing += b;
        if (e.hasRet) { swprintf(b, 160, L"; Return address overwritten with 0x%08X%s.\r\n", e.ret, e.winexec ? L" - Equation Editor's call to WinExec, which runs the name" : L""); out.listing += b; }
        out.listing += L"\r\nCommand run by WinExec:\r\n    " + e.command + L"\r\n";
        return;
    }
    Emu em(p, n, out);
    if (e.hasRet) out.steps.push_back(L"Overwrites the saved return address with " + Hex(e.ret, 8) + (InEqnedt(e.ret) ? L", code inside EQNEDT32.EXE," : L"") + L" so the font name runs as code");
    em.Run(kBase + (uint32_t)e.name, 3000000);
    out.stop = em.stop;
    if (out.jumps >= 8) {
        size_t at = 0;
        while (at < out.steps.size() && out.steps[at].find(L"Jumps to offset") == std::wstring::npos) at++;
        at = at < out.steps.size() ? at + 1 : std::min<size_t>(out.steps.size(), 1);
        out.steps.insert(out.steps.begin() + at, L"Hides its code behind " + std::to_wstring(out.jumps) + L" jumps (jump spaghetti)");
    }
    if (out.decrypted) {
        size_t at = 0;
        while (at < out.steps.size() && out.steps[at].find(L"layer") == std::wstring::npos) at++;
        out.steps.insert(out.steps.begin() + at, L"Decrypts " + std::to_wstring(out.decrypted) + L" bytes of its own code with a loop");
    }

    // text in decrypted bytes
    out.image = em.mem;
    const Bytes& m = out.image;
    auto touched = [&](size_t a, size_t b) { for (size_t k = a; k < b; k++) if (em.written[k]) return true; return false; };
    for (size_t i = 0; i < m.size();) {
        size_t s = i;
        while (i < m.size() && m[i] >= 32 && m[i] < 127) i++;
        if (i - s >= 5 && touched(s, i)) out.strings.push_back(std::wstring(m.begin() + s, m.begin() + i));
        if (i == s) i++;
    }
    for (size_t al = 0; al < 2; al++)
        for (size_t i = al; i + 1 < m.size();) {
            size_t s = i;
            std::wstring w;
            while (i + 1 < m.size() && m[i] >= 32 && m[i] < 127 && m[i + 1] == 0) { w += (wchar_t)m[i]; i += 2; }
            if (w.size() >= 5 && touched(s, i)) out.strings.push_back(w);
            if (i == s) i += 2;
        }
    for (auto& s : out.strings) if (IsApi(s) && std::find(out.apis.begin(), out.apis.end(), s) == out.apis.end()) out.apis.push_back(s);
    if (!out.apis.empty()) {
        std::wstring s = L"The decrypted code names the Windows functions ";
        for (size_t k = 0; k < out.apis.size(); k++) s += (k ? L", " : L"") + out.apis[k];
        out.steps.push_back(s);
    }
    for (auto& s : out.strings)
        if (s.find(L"://") != std::wstring::npos || s.find(L":\\") != std::wstring::npos || s.find(L'%') != std::wstring::npos)
            out.steps.push_back(L"The decrypted code contains: " + s);

    // listing
    std::wstring& L = out.listing;
    if (e.font) L += L"; Exploit code hidden in the font name of an Equation Editor FONT record (" + e.cve + L").\r\n";
    else L += L"; x86 code found inside the object's data (execution starts at offset " + Hex((uint32_t)e.name, 4) + L"; the data is not a valid Equation stream).\r\n";
    L += L"; Followed in OleViewer's own x86 emulator: nothing was run, Windows calls were only recorded.\r\n";
    L += L"; Offsets are from the start of the object's data. Each instruction is shown once, in the order it first ran;\r\n";
    L += L"; plain jumps are hidden (" + std::to_wstring(out.jumps) + L" followed).\r\n\r\n";
    for (auto& ln : em.lines) {
        if (ln.at == 0xFFFFFFFF) { L += L"\r\n; ---- now running bytes that the loop above decrypted ----\r\n"; continue; }
        Insn x;
        size_t off = ln.at - kBase;
        if (Decode(&em.mem[off], em.mem.size() - off, (uint32_t)off, x) && x.op == O_JMP && x.rel) continue;
        wchar_t b[64];
        std::wstring bytes;
        Decode(&em.mem[off], em.mem.size() - off, (uint32_t)off, x);
        for (int k = 0; k < x.len && k < 8; k++) { swprintf(b, 64, L"%02X ", em.mem[off + k]); bytes += b; }
        swprintf(b, 64, L"%04X  ", (unsigned)off);
        std::wstring line = b + bytes;
        if (line.size() < 32) line.append(32 - line.size(), L' ');
        line += ln.text;
        long c = em.count[ln.at];
        std::wstring note = ln.note;
        if (c > 1) note += (note.empty() ? L"" : L"; ") + std::wstring(L"ran ") + std::to_wstring(c) + L" times";
        if (!note.empty()) { if (line.size() < 64) line.append(64 - line.size(), L' '); line += L"; " + note; }
        L += line + L"\r\n";
    }
    L += L"\r\n; Emulation ended: " + out.stop + L"\r\n";
    if (!out.strings.empty()) {
        L += L"\r\n; ---- Text found in the decrypted code ----\r\n";
        for (auto& s : out.strings) L += L";   " + s + L"\r\n";
    }
}
