// rtf.cpp - reads RTF the way Word does, to find embedded objects even when they are hidden with
// decoy groups, \bin runs, control-word numbers and junk text that simpler decoders take for data.
#include "rtf.h"
#include <cstring>

namespace {

bool Alpha(uint8_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool Digit(uint8_t c) { return c >= '0' && c <= '9'; }
int HexVal(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 0x20;
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}
uint32_t U32(const uint8_t* p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

// Reads a control word at d[p] == '\\' followed by a letter. Returns the word, its parameter text and
// moves p past the optional space delimiter.
struct Word { std::string name, param; };
bool ReadWord(const Bytes& d, size_t& p, Word& w) {
    size_t n = d.size(), q = p + 1;
    if (q >= n || !Alpha(d[q])) return false;
    size_t s = q;
    while (q < n && Alpha(d[q]) && q - s < 255) q++;
    w.name.assign((const char*)&d[s], q - s);
    size_t ps = q;
    if (q < n && d[q] == '-') q++;
    while (q < n && Digit(d[q])) q++;
    w.param.assign((const char*)&d[ps], q - ps);
    if (q < n && d[q] == ' ') q++;
    p = q;
    return true;
}
long Param(const std::string& s) {
    long v = 0;
    for (char c : s) if (Digit((uint8_t)c)) { v = v * 10 + (c - '0'); if (v > 0x7FFFFFFF / 10) break; }
    return s.size() && s[0] == '-' ? -v : v;
}

// Destinations Word skips even without \* when they appear inside \objdata.
bool SkippedDest(const std::string& w) {
    static const char* k[] = { "fonttbl", "colortbl", "stylesheet", "info", "pict", "nextfile", "template", "field", "fldinst", "fldrslt",
        "themedata", "colorschememapping", "datastore", "xmlnstbl", "latentstyles", "rsidtbl", "listtable", "listoverridetable", "generator",
        "bkmkstart", "bkmkend", "shp", "shpinst", "sp", "sv", "sn", "header", "footer", "footnote", "annotation", "atnid", "atnauthor",
        "result", "objclass", "objname", "objalias", "objsect", "objtime", "objdata", "revtbl", "userprops", "docvar", "xe", "tc", "txe",
        "blipuid", "panose", "falt", "fname", "comment", "company", "operator", "title", "subject", "author", "keywords", "doccomm", nullptr };
    for (int i = 0; k[i]; i++) if (w == k[i]) return true;
    return false;
}

// Destinations that hold large hex data in ordinary documents.
bool IsLegitBlob(const std::string& w) {
    return w == "themedata" || w == "colorschememapping" || w == "datastore" || w == "objdata" || w == "blipuid" || w == "panose" ||
           w == "passwordhash" || w == "wgrffmtfilter" || w == "xmlopen" || w == "bkmkstart" || w == "pnseclvl" || w == "rsidtbl";
}

bool IsObjType(const std::string& w) {
    return w == "objemb" || w == "objlink" || w == "objautlink" || w == "objsub" || w == "objpub" || w == "objicemb" || w == "objhtml" || w == "objocx";
}

// Decodes \objdata from d[p] (just after the control word) to the end of its group.
size_t DecodeObjdata(const Bytes& d, size_t p, RtfObject& o) {
    size_t n = d.size();
    int lvl = 0, hi = -1, skip = -1, skipDigits = 0;
    while (p < n) {
        uint8_t c = d[p];
        if (c == '{') {
            if (skip < 0 && hi >= 0) { o.droppedNibbles++; hi = -1; }   // Word drops a lone hex digit when a group opens
            lvl++; p++;
            if (skip < 0 && p < n && d[p] == '\\') {
                Word w; size_t q = p;
                bool star = p + 1 < n && d[p + 1] == '*';
                if (star || (ReadWord(d, q, w) && SkippedDest(w.name))) { skip = lvl; skipDigits = 0; }
            }
            continue;
        }
        if (c == '}') {
            p++;
            if (lvl == 0) break;
            if (skip == lvl) { if (skipDigits) { o.decoyGroups++; o.strayDigits += skipDigits; } skip = -1; }
            lvl--;
            continue;
        }
        if (c == '\\') {
            Word w;
            if (ReadWord(d, p, w)) {
                if (w.name == "bin") {
                    long len = Param(w.param);
                    if (len < 0) len = 0;
                    if ((size_t)len > n - p) len = (long)(n - p);
                    if (skip < 0) { o.binWords++; if (hi < 0) o.data.insert(o.data.end(), d.begin() + p, d.begin() + p + len); }
                    p += len;
                    continue;
                }
                if (skip >= 0) { for (char ch : w.param) if (Digit((uint8_t)ch)) skipDigits++; if (w.name == "objupdate") o.objupdateHidden = true; continue; }
                if (lvl > 0 && SkippedDest(w.name)) { skip = lvl; skipDigits = 0; continue; }   // a destination word anywhere in a group hides the rest of it
                for (char ch : w.param) if (Digit((uint8_t)ch)) o.strayDigits++;
                if (w.name == "objupdate") o.objupdate = true;
                else if (IsObjType(w.name)) o.type = w.name;
                else o.otherWords++;
                continue;
            }
            p++;
            if (p < n && d[p] == '\'') { if (skip < 0) o.escapes++; p += 3; continue; }
            if (p < n) p++;                     // control symbol: \{ \} \\ \~ \- \3 ...
            continue;
        }
        p++;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { if (skip < 0) o.padBytes++; continue; }
        if (skip >= 0) o.skipText++;
        int v = HexVal(c);
        if (v < 0) continue;
        if (skip >= 0) { skipDigits++; continue; }
        if (hi < 0) hi = v; else { o.data.push_back((uint8_t)(hi << 4 | v)); hi = -1; }
    }
    o.oddNibble = hi >= 0;
    return p;
}

} // namespace

bool Ole1Parse(const Bytes& d, Ole1& o) {
    o = Ole1();
    size_t n = d.size();
    if (n < 12) return false;
    o.version = U32(&d[0]); o.format = U32(&d[4]);
    uint32_t cl = U32(&d[8]);
    if (cl == 0 || cl > 256 || 12 + cl > n) return false;
    o.cls.assign((const char*)&d[12], cl);
    while (!o.cls.empty() && o.cls.back() == 0) o.cls.pop_back();
    size_t p = 12 + cl;
    auto str = [&](std::string& s) {
        if (p + 4 > n) return false;
        uint32_t l = U32(&d[p]); p += 4;
        if (l > 0x10000 || l > n - p) return false;
        s.assign((const char*)&d[p], l); p += l;
        while (!s.empty() && s.back() == 0) s.pop_back();
        return true;
    };
    if (o.format == 1 || o.format == 2) {
        if (!str(o.topic) || !str(o.item)) { o.ok = true; return true; }
        if (o.format == 2 && p + 4 <= n) {
            uint32_t sz = U32(&d[p]); p += 4;
            o.nativeOff = p;
            o.nativeSize = sz > n - p ? n - p : sz;
        }
    }
    o.ok = true;
    return true;
}

std::string Ole1KnownClass(const std::string& cls) {
    static const char* k[] = { "Equation.3", "Equation.2", "Equation", "Package", "OLE2Link", "htmlfile", "Word.Document.8", "Word.Document.12",
        "Word.Document.6", "Excel.Sheet.8", "Excel.Sheet.12", "Excel.Sheet.5", "PowerPoint.Show.8", "PowerPoint.Show.12", "Paint.Picture",
        "PBrush", "MSGraph.Chart.8", "AcroExch.Document", "AcroExch.Document.DC", "Forms.HTML:Image.1", "Forms.HTML:Submitbutton.1",
        "ShockwaveFlash.ShockwaveFlash", "Word.Picture.8", "StaticMetafile", "StaticDib", "Shell.Explorer.1", "WordPad.Document.1", nullptr };
    for (int i = 0; k[i]; i++) if (!_stricmp(cls.c_str(), k[i])) return k[i];
    return "";
}

void RtfScan(const Bytes& d, RtfInfo& out) {
    out = RtfInfo();
    size_t n = d.size(), p = 0;
    int level = 0, objLevel = -1;
    RtfObject pending;                     // flags of an \object group seen before its \objdata
    int current = -1;                      // object index while its group is open
    while (p < n) {
        uint8_t c = d[p];
        if (c == '{') {
            level++; p++;
            if (p + 1 < n && d[p] == '\\' && Digit(d[p + 1])) out.junkGroups++;
            // {\*\word <hex...>}: a large hex blob in a group Word ignores
            if (p + 2 < n && d[p] == '\\' && d[p + 1] == '*' && d[p + 2] == '\\' && out.hidden.size() < 16) {
                size_t q = p + 2;
                Word w;
                if (ReadWord(d, q, w) && !IsLegitBlob(w.name)) {
                    size_t e = q, digits = 0;
                    while (e < n && d[e] != '}' && (HexVal(d[e]) >= 0 || d[e] == ' ' || d[e] == '\r' || d[e] == '\n' || d[e] == '\t')) { if (HexVal(d[e]) >= 0) digits++; e++; }
                    if (e < n && d[e] == '}' && digits >= 512) {
                        RtfInfo::Hidden h; h.word = w.name; h.offset = p - 1;
                        int hv = -1;
                        for (size_t k = q; k < e; k++) { int v = HexVal(d[k]); if (v < 0) continue; if (hv < 0) hv = v; else { h.data.push_back((uint8_t)(hv << 4 | v)); hv = -1; } }
                        out.hidden.push_back(std::move(h));
                        p = e + 1; level--;
                    }
                }
            }
            continue;
        }
        if (c == '}') {
            if (level == objLevel) { objLevel = -1; current = -1; pending = RtfObject(); }
            level--; p++;
            continue;
        }
        if (c == '\\') {
            Word w;
            size_t at = p;
            if (ReadWord(d, p, w)) {
                if (out.header.empty()) out.header = w.name;
                if (w.name.size() >= 20) out.longWords++;
                if (w.name == "bin") { long len = Param(w.param); if (len > 0) p += (size_t)len > n - p ? n - p : (size_t)len; continue; }
                if (w.name == "object") { objLevel = level; pending = RtfObject(); current = -1; continue; }
                if (w.name == "objupdate") { if (current >= 0) out.objects[current].objupdate = true; else pending.objupdate = true; continue; }
                if (IsObjType(w.name)) { if (current >= 0) out.objects[current].type = w.name; else pending.type = w.name; continue; }
                if (w.name == "objclass") {
                    std::string cls;
                    while (p < n && d[p] != '}' && d[p] != '{' && d[p] != '\\' && cls.size() < 128) cls += (char)d[p++];
                    while (!cls.empty() && (cls.back() == ' ' || cls.back() == '\r' || cls.back() == '\n')) cls.pop_back();
                    if (current >= 0) out.objects[current].objclass = cls; else pending.objclass = cls;
                    continue;
                }
                if (w.name == "objdata" && out.objects.size() < 64) {
                    RtfObject o = pending;
                    o.offset = at;
                    for (char ch : w.param) if (Digit((uint8_t)ch)) o.strayDigits++;
                    p = DecodeObjdata(d, p, o);
                    level--;                                   // DecodeObjdata consumed the closing brace
                    if (level < objLevel) objLevel = -1;
                    Ole1Parse(o.data, o.ole);
                    out.objects.push_back(o);
                    current = objLevel >= 0 ? (int)out.objects.size() - 1 : -1;
                    continue;
                }
                continue;
            }
            p++;
            if (p < n && d[p] == '\'') p += 3; else if (p < n) p++;
            continue;
        }
        if (c >= 0x80) out.highBytes++;
        p++;
    }
}
