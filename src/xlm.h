// xlm.h - Excel 97-2003 (BIFF8) workbooks: sheets, names, cells and Excel 4.0 (XLM) macro formulas.
//         Decrypts workbooks protected with Excel's built-in default password (RC4 / RC4 CryptoAPI).
//         Nothing is ever run: formulas are only decoded into text and, in deobf, folded by a tiny evaluator.
#pragma once
#include "cfb.h"
#include <map>
#include <memory>
#include <string>
#include <vector>

// Formula tree, built from the compiled tokens (ptgs) or parsed from formula text.
struct XNode;
typedef std::shared_ptr<XNode> XPtr;
struct XNode {
    enum K { NUM, STR, BOOL, ERR, MISS, REF, AREA, NAME, FUNC, BIN, NEG, PCT, PAREN, ARRAY, BAD } k = BAD;
    double n = 0;
    std::wstring s;                 // text, name, function name or operator
    int sheet = -1;                 // REF/AREA: sheet index, -1 = the formula's own sheet
    int row = 0, col = 0, row2 = 0, col2 = 0;
    bool relR = false, relC = false;   // R1C1 text references relative to the cell (resolved when parsed)
    std::vector<XPtr> a;            // arguments / operands
};

struct XlmCell {
    int row = 0, col = 0;
    bool formula = false;
    XPtr f;                         // formula
    bool hasValue = false;          // constant cell, or a formula's saved result
    bool isNum = false;
    double num = 0;
    std::wstring text;              // value as text
};

struct XlmSheet {
    std::wstring name;
    int type = 0;                   // 0 worksheet, 1 Excel 4.0 macro sheet, 2 chart, 6 VBA module
    int vis = 0;                    // 0 visible, 1 hidden, 2 very hidden
    std::map<std::pair<int, int>, XlmCell> cells;     // (col, row) -> cell: column by column, like macros run
    std::vector<std::pair<int, int>> lines;           // listing line -> (col, row), (-1,-1) for remarks
    int formulas = 0;
};

struct XlmName {
    std::wstring name;              // "Auto_Open" for the built-in one
    bool builtin = false, hidden = false;
    XPtr f;                         // what it refers to
};

struct XlmBook {
    bool biff8 = false;
    bool encrypted = false, decrypted = false;
    std::wstring encryption;        // e.g. "RC4 CryptoAPI, default password VelvetSweatshop"
    Bytes plain;                    // decrypted Workbook stream (only when decrypted)
    std::vector<XlmSheet> sheets;
    std::vector<XlmName> names;
    std::vector<std::wstring> sst;
    std::vector<int> xti;           // EXTERNSHEET entry -> sheet index (-1 = other workbook)
    int MacroSheets() const { int n = 0; for (auto& s : sheets) n += s.type == 1; return n; }
};

bool XlmIsBiff8(const Bytes& stream);
void XlmParse(const Bytes& workbookStream, XlmBook& out);
// "=EXEC(""cmd"")" style text of a formula on 'sheet'.
std::wstring XlmFormulaText(const XlmBook& b, const XPtr& f, int sheet);
std::wstring XlmCellName(int row, int col);                    // 0-based -> "J19"
std::wstring XlmRef(const XlmBook& b, int sheet, int row, int col, int fromSheet);   // "Macro1!J19" or "J19"
// Readable listing of one sheet (fills sheet.lines).
std::wstring XlmListing(XlmBook& b, int sheet);
// Formula text (with or without the leading '=') -> tree; null if it cannot be parsed.
// row/col: the cell the formula belongs to (for relative R1C1 references).
XPtr XlmParseText(const XlmBook& b, const std::wstring& text, int sheet, int row, int col);
const wchar_t* XlmVisibility(int vis);
// Names starting with Auto_Open / Auto_Close run by themselves.
bool XlmIsAutoName(const std::wstring& name, bool* close = nullptr);
// Plain-English meaning of an Excel 4.0 function, or "".
std::wstring XlmFunctionHelp(const std::wstring& upperName);
