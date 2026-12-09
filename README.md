# OleViewer

OleViewer lets you look inside Microsoft Office files (Word, Excel, PowerPoint and RTF) without opening them in Office.
It shows the hidden parts of a document, such as macros and embedded files, and helps you understand what they do.

It is one small program. No installation is needed: download it and run it.

![OleViewer showing a macro with plain-English explanations](docs/main.png)

## Features

- **See everything inside a document**: every part, stream and embedded file in a tree. Items with URLs or suspicious code are shown in red and bold.
- **Read VBA macros** with colors and a plain-English explanation of each line.
- **Uncover hidden commands**: pieces are joined and layers peeled (cmd tricks, PowerShell `-e`, Base64, character-swap ciphers), showing the real command and the addresses it contacts.
- **Read Excel 4.0 (XLM) macros** and open Excel files protected with the default password.
- **Unmask RTF and Office exploits**: junk and decoy tricks in RTF, Equation Editor exploits (followed in a built-in x86 emulator), remote template injection and link-object beacons.
- **Decode droppers**: dropped JScript/VBScript, Word document-variable droppers, injected shellcode and network stagers.
- **Clean up messy macros**: hide junk lines and replace random names with readable ones.
- **Risk verdict** with a list of findings and indicators (URLs, IPs, files).
- **Flow diagrams** of the document structure and of what the macros do, with zoom.
- **Extract** any part or everything, **edit macros** into a new file, and **export a report** (PDF, DOCX, text, JSON).
- **Start page** with recent files, so you can reopen a sample with a double-click.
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
