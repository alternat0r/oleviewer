# OleViewer

OleViewer lets you look inside Microsoft Office files (Word, Excel, PowerPoint and RTF) without opening them in Office.
It shows the hidden parts of a document, such as macros and embedded files, and helps you understand what they do.

It is one small program. No installation is needed: download it and run it.

![OleViewer showing a macro with plain-English explanations](docs/main.png)

## What it can do

- **Show everything inside a document**: every part, stream and embedded file, in a tree on the left.
- **Read macros (VBA) with colors**, and **explain each line in plain English** on the right side, so you don't need to know VBA.
- **Uncover hidden commands**: many harmful macros hide what they run by chopping text into hundreds of small pieces and scrambling it in several layers. OleViewer puts the pieces back together and peels off each layer (cmd tricks, PowerShell `-e`, Base64), then shows the real command and the web addresses it downloads from. It does this without running anything.
- **Read old Excel 4.0 (XLM) macros**: these hide in spreadsheet cells, often on a hidden sheet, and start through `Auto_Open`. OleViewer finds the macro sheets, lists their formulas in the order they run, explains each one, and follows the macro from its start cell to work out what it builds with `CHAR()`, `&` and `FORMULA` and then runs with `EXEC` or `CALL`.
- **Open encrypted Excel files**: many harmful workbooks are encrypted with Excel's built-in default password so scanners can't read them, while Excel still opens them without asking. OleViewer decrypts these too, and reports workbooks protected by a real password.
- **Unmask RTF exploits**: harmful RTF files hide an embedded object behind junk text and decoy data that Word skips but many tools misread. OleViewer reads the object the way Word does, points out each trick, and recognizes Equation Editor exploits (CVE-2017-11882 / CVE-2018-0802). It follows the exploit code in its own small x86 emulator (nothing is run on your computer), peels off encrypted layers, and shows the web address and file the attack uses.
- **Read dropped scripts**: JScript and VBScript files hidden inside documents are read without running them. OleViewer joins split strings, applies split/join, replace and character codes, follows COM names built from pieces, and shows the command lines that `WScript.Shell.Run`, `Exec`, `ShellExecute` and WMI start, then peels PowerShell `-EncodedCommand` layers. It also covers Equation Editor exploits whose font name is simply a command line, and hex data hidden in RTF groups that Word ignores. OleViewer also says when an Equation Editor object is really garbage (no valid equation data, high entropy) instead of implying an exploit, and reports whitespace padding and decoy text used to confuse scanners. For Word files it also catches remote template injection (an external `attachedTemplate`, `oleObject`, frame or sub-document link), even when the relationship file was rewritten with an XML namespace prefix, and shows it in the attack flow. Clicking a box in the flow diagram opens the code behind it (the URL in the relationship file, the font-name command, the decoded PowerShell, the dropped script). An RTF file hidden inside a Word, Excel or PowerPoint file is shown in red and bold in the tree and analysed like any other RTF. Word document variables (the hidden data store of `.doc` and `.docx` files) are shown as an item, and macro droppers that rebuild a file from them (numbered chunks, Base64, XOR key) are decoded statically: the dropped executable appears in the tree with its hash, and Base64 script statements in the macro are decoded too. In the tree, every item that holds a URL or suspicious code (and any RTF stored inside an Office file) is drawn in red and bold, so the important parts stand out at a glance. The start page lists tips and shortcuts, and Esc asks before exiting. Link objects that call a server when the document opens (tracking beacons, WebDAV/UNC paths, frames into the Windows diagnostics folder) are reported together as "layered remote loading", with the targets shown in the flow diagrams. The tree pane stays scrolled to the far left unless you scroll it sideways yourself. The flow diagrams have small + and - zoom buttons in the lower right corner (Ctrl+wheel still works). Long lines in the viewer wrap at the window width (View > Wrap long lines, Ctrl+L; on by default), and the tree has Expand all / Collapse all in its right-click menu. When a file opens and no item stands out in the tree, the flow diagram (macro flow if the file has macros, otherwise OLE flow) opens by itself. A toolbar under the menu switches between the code view, the OLE flow and the macro flow (the active view is highlighted).
- **Clean up messy macros**: hide junk lines that do nothing, and replace random names like `bEFUjaiNL` with readable ones like `StrPart01`.
- **Point out risky behavior**, like downloading files, running programs or hiding errors, and give the file a risk verdict.
- **Draw diagrams** of how the document is built and what its macros do when the document opens.
- **Save any part to a file**, or extract everything at once.
- **Edit macros** and save the result as a new document. The original file is never changed.
- **Export a report** as PDF, Word (DOCX), text or JSON.
- **Command line version** for scripts and batch work.

OleViewer never runs the macros it shows. It only reads the file.

![Macro flow diagram](docs/macro-flow.png)

![How the document is built](docs/ole-flow.png)

## Supported files

- Old Office files: `.doc`, `.xls`, `.ppt` (and their templates)
- New Office files: `.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm` (and their templates)
- `.rtf` files with embedded objects
- Raw `vbaProject.bin` and other OLE files

## How to use

1. Run `oleviewer.exe`.
2. Open a file with **File → Open** (`Ctrl+O`), or drag it onto the window.
3. Click an item in the tree to see what's inside.

Useful keys:

| Key | What it does |
|---|---|
| `Ctrl+O` | Open a file |
| `Ctrl+F`, `F3` | Find text |
| `F8` | Jump to the next macro |
| `Ctrl+M` | Turn line explanations on or off |
| `Ctrl+J` | Hide or show junk lines |
| `Ctrl+N` | Readable names on or off |
| `Ctrl+9` | Show the decoded hidden commands |
| `Ctrl+7` / `Ctrl+8` | Show the document diagram / the macro diagram |
| `F2` | Edit the selected macro |
| `F12` | Save a copy with your macro changes |
| `Ctrl+S` | Save the selected item to a file |
| `Ctrl+E` | Extract everything |
| `Ctrl+R` | Export a report |
| `Ctrl+1` to `Ctrl+6` | Show as Auto, Hex, Text, XML, VBA or Strings |
| `Ctrl+W` | Close the document |

Tips:

- Right-click text to copy it. Double-click a word or a quoted string to select it.
- Click a name to highlight it everywhere. Double-click a function name to jump to where it is written.
- The bar at the bottom shows the explanation of the line you clicked, which helps with very long lines.
- Right-click an item in the tree to save it.
- You can move the window by dragging any empty space, including empty parts of the tree and the text area.
- Settings (`Ctrl+,`) are saved in `oleviewer.ini` next to the program.

## Command line

Use `oleviewer.com` (or just type `oleviewer` in a terminal) for the command line version:

```
oleviewer list    <file>                    show everything inside the file
oleviewer vba     <file> [--explain]        show all macros, VBA and Excel 4.0 (with explanations)
                  [--hide-junk] [--rename]  without junk lines / with readable names
oleviewer deobfuscate <file>                show the hidden commands, decoded
oleviewer extract <file> <path> [-o out]    save one item
oleviewer extract-all <file> [-o folder]    save everything
oleviewer report  <file> -o report.pdf      save a report (pdf, docx, txt or json)
oleviewer flow    <file> [--ole|--macro]    show the diagrams as text
oleviewer replace-vba <file> <module> <new.bas> [-o out]
                                            replace a macro and save a new file
oleviewer --help                            show all commands and options
```

Examples:

```
oleviewer vba invoice.docm --explain
oleviewer deobfuscate suspicious.doc
oleviewer report invoice.docm -o invoice_report.pdf
oleviewer extract-all invoice.docm -o invoice_parts
```

## Install (optional)

OleViewer runs fine from any folder. If you want it in the Start menu and in your terminal:

```
oleviewer --install       add to Start menu, "Open with" and PATH (current user only)
oleviewer --uninstall     remove it again
```

You don't need administrator rights. You can also uninstall from **Settings → Apps**.

## Build it yourself

You need Visual Studio 2022 (or its Build Tools).

```
build.bat              build the 64-bit version
build.bat x86          build the 32-bit version
build.bat --no-bump    build without changing the version number
```

The programs are written to `bin\x64\` (or `bin\x86\`). You can also open `OleViewer.vcxproj` in Visual Studio.

To make test files without Office, run `tools\make_samples.py <folder>`.

## Disclaimer

OleViewer is made for learning, research, and checking documents you own or are allowed to check.
Don't use it to create or spread harmful documents. Files you open or extract may contain real malware,
so handle unknown files carefully, ideally in a safe, isolated computer. The software comes with no warranty.

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
