// rtf.h - RTF embedded objects, decoded the way Word reads them, plus the tricks used to hide them.
#pragma once
#include "cfb.h"
#include <string>
#include <vector>

// OLE 1.0 object header ([MS-OLEDS] 2.2.4/2.2.5) at the start of \objdata.
struct Ole1 {
    bool ok = false;
    uint32_t version = 0, format = 0;          // format 1 = linked, 2 = embedded
    std::string cls, topic, item;
    size_t nativeOff = 0, nativeSize = 0;      // embedded objects: native data
};
bool Ole1Parse(const Bytes& d, Ole1& o);

struct RtfObject {
    size_t offset = 0;                         // of the \objdata control word in the file
    Bytes data;                                // decoded \objdata
    std::string type;                          // objemb, objlink, objautlink, objocx, objhtml, objsub, objpub, objicemb
    std::string objclass;                      // {\*\objclass ...}
    bool objupdate = false;
    int decoyGroups = 0;                       // groups Word skips inside \objdata that hold hex digits
    int strayDigits = 0;                       // hex digits Word skips (decoy groups, control word numbers)
    int binWords = 0, escapes = 0, otherWords = 0;  // \bin, \'hh and other control words inside \objdata
    bool oddNibble = false;                    // an odd number of hex digits
    size_t padBytes = 0;                       // whitespace between the hex digits of the object data
    size_t skipText = 0;                       // non-blank characters inside groups Word skips (decoy text)
    bool objupdateHidden = false;              // \objupdate written inside the object data group, where Word ignores it
    int droppedNibbles = 0;                    // lone hex digits Word drops when a group opens
    Ole1 ole;
    int node = -1, nativeNode = -1;            // tree items (set by Document)
};
struct RtfInfo {
    std::string header;                        // first control word without its number, normally "rtf"
    int longWords = 0;                         // control words of 20+ letters (random names)
    int junkGroups = 0;                        // groups opened by a control symbol, e.g. {\7...
    int highBytes = 0;                         // raw bytes >= 0x80 in the text
    std::vector<RtfObject> objects;
    struct Hidden { std::string word; size_t offset = 0; Bytes data; int node = -1; };
    std::vector<Hidden> hidden;                // large hex blobs in ignored groups such as {\*\svb ...}
};
void RtfScan(const Bytes& rtf, RtfInfo& out);
// The class name as Office writes it ("Equation.3" for "eqUAtIOn.3"), or empty when not a known class.
std::string Ole1KnownClass(const std::string& cls);
