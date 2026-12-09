"""Generates synthetic test documents for OleViewer (no Office needed).

    python tools/make_samples.py <out_dir>

Produces: sample.doc (OLE2 with VBA + embedded Package), sample.docm (OOXML with
vbaProject.bin + oleObject), sample.rtf (\\objdata), sample_truncated.doc (corrupt).
"""
import os, struct, sys, zipfile

# ---------------------------------------------------------------- MS-OVBA compression
def ovba_compress(data: bytes) -> bytes:
    out = bytearray(b"\x01")
    for cs in range(0, len(data), 4096):
        chunk = data[cs:cs + 4096]
        body, pos = bytearray(), 0
        while pos < len(chunk):
            fpos = len(body); body.append(0); flags = 0
            for bit in range(8):
                if pos >= len(chunk):
                    break
                bc = 4
                while (1 << bc) < pos:
                    bc += 1
                max_len = (0xFFFF >> bc) + 3
                best_len, best_off = 0, 0
                for off in range(1, min(pos, 1 << (16 - bc)) + 1):
                    l = 0
                    while l < max_len and pos + l < len(chunk) and chunk[pos + l - off] == chunk[pos + l]:
                        l += 1
                    if l > best_len:
                        best_len, best_off = l, off
                if best_len >= 3:
                    body += struct.pack("<H", ((best_off - 1) << (16 - bc)) | (best_len - 3))
                    flags |= 1 << bit; pos += best_len
                else:
                    body.append(chunk[pos]); pos += 1
            body[fpos] = flags
        if len(body) > 4096:
            out += struct.pack("<H", 0x3000 | 4095) + chunk.ljust(4096, b"\0")
        else:
            out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)

# ---------------------------------------------------------------- CFB writer (v3, 512-byte sectors)
ENDCHAIN, FREE, FATSECT, NOSTREAM = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFF

def cfb_build(streams: dict) -> bytes:
    """streams: {'Storage/Sub/Stream': bytes}"""
    entries = [{"name": "Root Entry", "type": 5, "kids": [], "data": b""}]
    index = {"": 0}
    for path in sorted(streams):
        parts = path.split("/")
        for i in range(len(parts)):
            key = "/".join(parts[:i + 1])
            if key in index:
                continue
            is_stream = i == len(parts) - 1
            entries.append({"name": parts[i], "type": 2 if is_stream else 1, "kids": [],
                            "data": streams[path] if is_stream else b""})
            index[key] = len(entries) - 1
            entries[index["/".join(parts[:i])]]["kids"].append(index[key])
    sectors, mini = [], bytearray()
    fat, minifat = [], []

    def alloc(data):
        if not data:
            return ENDCHAIN
        start = len(sectors)
        n = (len(data) + 511) // 512
        for k in range(n):
            sectors.append(data[k * 512:(k + 1) * 512].ljust(512, b"\0"))
            fat.append(start + k + 1 if k < n - 1 else ENDCHAIN)
        return start

    for e in entries[1:]:
        if e["type"] != 2:
            e["start"] = 0
            continue
        d = e["data"]
        if len(d) >= 4096:
            e["start"] = alloc(d)
        elif d:
            start = len(mini) // 64
            n = (len(d) + 63) // 64
            mini += d.ljust(n * 64, b"\0")
            minifat.extend(start + k + 1 if k < n - 1 else ENDCHAIN for k in range(n))
            e["start"] = start
        else:
            e["start"] = ENDCHAIN
    entries[0]["start"] = alloc(bytes(mini))
    entries[0]["size"] = len(mini)
    mf_start = alloc(b"".join(struct.pack("<I", x) for x in minifat)) if minifat else ENDCHAIN
    n_minifat_sectors = (len(minifat) * 4 + 511) // 512

    for e in entries:   # children as a right-linked chain, sorted per spec
        kids = sorted(e["kids"], key=lambda i: (len(entries[i]["name"]), entries[i]["name"].upper()))
        e["child"] = kids[0] if kids else NOSTREAM
        for a, b in zip(kids, kids[1:] + [None]):
            entries[a]["right"] = b if b is not None else NOSTREAM
    dirdata = bytearray()
    for e in entries:
        name = e["name"].encode("utf-16-le") + b"\0\0"
        size = e.get("size", len(e["data"]))
        dirdata += name.ljust(64, b"\0") + struct.pack("<HBB", len(name), e["type"], 1)
        dirdata += struct.pack("<III", NOSTREAM, e.get("right", NOSTREAM), e["child"])
        dirdata += b"\0" * 16 + struct.pack("<I", 0) + b"\0" * 16
        dirdata += struct.pack("<IIi", e["start"], size, 0)
    while len(dirdata) % 512:
        dirdata += (b"\0" * 64 + struct.pack("<HBB", 0, 0, 0) + struct.pack("<III", NOSTREAM, NOSTREAM, NOSTREAM)).ljust(128, b"\0")
    dir_start = alloc(bytes(dirdata))

    nfat = 1
    while (len(sectors) + nfat) > nfat * 128:
        nfat += 1
    fat_start = len(sectors)
    fat.extend([FATSECT] * nfat)
    fatbytes = b"".join(struct.pack("<I", x) for x in fat).ljust(nfat * 512, b"\xff")
    for k in range(nfat):
        sectors.append(fatbytes[k * 512:(k + 1) * 512])
    difat = [fat_start + k for k in range(nfat)] + [FREE] * (109 - nfat)
    hdr = bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
    hdr += b"\0" * 6 + struct.pack("<IIIIIIIII", 0, nfat, dir_start, 0, 4096, mf_start, n_minifat_sectors, ENDCHAIN, 0)
    hdr += b"".join(struct.pack("<I", x) for x in difat)
    assert len(hdr) == 512
    return hdr + b"".join(sectors)

# ---------------------------------------------------------------- VBA project
VBA_SRC = (
    'Attribute VB_Name = "{name}"\r\n'
    "Option Explicit\r\n\r\n"
    "' Synthetic macro for OleViewer testing - harmless\r\n"
    "Sub AutoOpen()\r\n"
    "    Dim s As String, i As Integer\r\n"
    '    s = "cmd.exe /c echo ""hello"""\r\n'
    "    For i = 1 To 10\r\n"
    "        s = s & Chr(65 + i)   ' repeated repeated repeated text for copy tokens\r\n"
    "    Next i\r\n"
    "    Debug.Print s, &H1F + 42\r\n"
    "    Rem Shell s  (not executed)\r\n"
    "End Sub\r\n"
)

def rec(rid, data=b""):
    return struct.pack("<HI", rid, len(data)) + data

def vba_streams(prefix, modules):
    d = bytearray()
    d += rec(1, struct.pack("<I", 3)) + rec(2, struct.pack("<I", 0x409)) + rec(0x14, struct.pack("<I", 0x409))
    d += rec(3, struct.pack("<H", 1252)) + rec(4, b"VBAProject") + rec(5) + rec(0x40) + rec(6) + rec(0x3D)
    d += rec(7, struct.pack("<I", 0)) + rec(8, struct.pack("<I", 0))
    d += struct.pack("<HIIH", 9, 4, 1, 0)          # PROJECTVERSION (size field says 4, data is 6)
    d += rec(0x0C) + rec(0x3C)
    d += rec(0x0F, struct.pack("<H", len(modules))) + rec(0x13, struct.pack("<H", 0xFFFF))
    out = {}
    for name, src in modules.items():
        n = name.encode()
        d += rec(0x19, n) + rec(0x47, name.encode("utf-16-le")) + rec(0x1A, n) + rec(0x32, name.encode("utf-16-le"))
        d += rec(0x1C) + rec(0x48) + rec(0x31, struct.pack("<I", 0)) + rec(0x1E, struct.pack("<I", 0))
        d += rec(0x2C, struct.pack("<H", 0xFFFF)) + rec(0x21) + rec(0x2B)
        out[prefix + "VBA/" + name] = ovba_compress(src.encode("cp1252"))
    d += rec(0x10)
    out[prefix + "VBA/dir"] = ovba_compress(bytes(d))
    out[prefix + "VBA/_VBA_PROJECT"] = b"\xcc\x61\xff\xff\x00\x00\x00"
    out[prefix + "PROJECT"] = ("ID=\"{00000000-0000-0000-0000-000000000000}\"\r\n" +
                               "".join(f"Module={m}\r\n" for m in modules) + "Name=\"VBAProject\"\r\n").encode()
    return out

def ole10native(label, path, data):
    body = struct.pack("<H", 2) + label.encode() + b"\0" + path.encode() + b"\0"
    body += struct.pack("<I", 0x00030000) + struct.pack("<I", len(path) + 1) + path.encode() + b"\0"
    body += struct.pack("<I", len(data)) + data
    return struct.pack("<I", len(body)) + body

def main(out):
    os.makedirs(out, exist_ok=True)
    payload = b"Hello from an embedded package object!\r\nThis file was dropped into the document.\r\n"
    native = ole10native("hello.txt", "C:\\Users\\test\\hello.txt", payload)
    compobj = b"\x01\x00\xfe\xff\x03\x0a\x00\x00\xff\xff\xff\xff\x0c\x00\x03\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46" + b"\0" * 20
    mods = {"Module1": VBA_SRC.format(name="Module1"), "Helpers": VBA_SRC.format(name="Helpers") * 12}  # >4 KB -> multi chunk

    doc = {"WordDocument": bytes(range(256)) * 24, "1Table": b"\x00" * 300,
           "\x05SummaryInformation": b"\xfe\xff\x00\x00" + b"\x00" * 60,
           "ObjectPool/_1234/\x01Ole10Native": native, "ObjectPool/_1234/\x01CompObj": compobj}
    doc.update(vba_streams("Macros/", mods))
    blob = cfb_build(doc)
    open(os.path.join(out, "sample.doc"), "wb").write(blob)
    open(os.path.join(out, "sample_truncated.doc"), "wb").write(blob[:len(blob) * 2 // 3])

    vbabin = cfb_build(vba_streams("", mods))
    oleobj = cfb_build({"\x01Ole10Native": native, "\x01CompObj": compobj})
    with zipfile.ZipFile(os.path.join(out, "sample.docm"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>')
        z.writestr("word/document.xml", '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t xml:space="preserve">OleViewer test &amp; sample</w:t></w:r></w:p><!-- comment --><w:p><w:r><w:object><o:OLEObject Type="Embed" ProgID="Package" r:id="rId5"/></w:object></w:r></w:p></w:body></w:document>')
        z.writestr("word/vbaProject.bin", vbabin)
        z.writestr("word/embeddings/oleObject1.bin", oleobj)

    ole1 = struct.pack("<II", 0x0501, 2) + struct.pack("<I", 8) + b"Package\0" + struct.pack("<II", 0, 0) + struct.pack("<I", len(oleobj)) + oleobj
    hexs = ole1.hex()
    lines = "\n".join(hexs[i:i + 128] for i in range(0, len(hexs), 128))
    rtf = "{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}\\f0 OleViewer RTF sample\\par{\\object\\objemb{\\*\\objclass Package}\\objw100\\objh100{\\*\\objdata\n" + lines + "\n}}}"
    open(os.path.join(out, "sample.rtf"), "w").write(rtf)
    print("samples written to", out)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "samples")
