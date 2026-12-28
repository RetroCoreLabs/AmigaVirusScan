#!/usr/bin/env python3
"""Makes the list that leads from a virus name to its page in the Amiga Virus Encyclopedia.

    python src/eng/make-virus-pages.py                 make the list again
    python src/eng/make-virus-pages.py --missing       also print the names without a page
    python src/eng/make-virus-pages.py --loose         also print the names found under another kind, to check

Needs the finished command-line program (src/build.ps1 -SkipTests) and the virus library in its
data folder (amigavirusscan-cli library download): the names come from those two. Reads one page
of the encyclopedia, its index.

The boot block database names a page itself for many of its viruses, in their notes. That page is used
as it is. Any other name gets a page only when the index has the same name and all its lines lead to one page. Capitals,
spaces and punctuation make no difference, nor does the word "virus" or the v before a version number.
The name is looked for among the viruses of the same kind (boot block, or in files), then among the
others, as some viruses are both. Anything less certain gets no page: the programs then link to the
index. The "Other name" remarks of the index are not used: they led some names to another virus.

The result is src/AmigaVirusScan.Core/Database/virus-pages.txt: kind, name and page, with tabs between.
"""
import html
import os
import re
import subprocess
import sys
import urllib.request

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(SRC, "publish", "amigavirusscan-cli.exe")
DATABASE = os.path.join(SRC, "AmigaVirusScan.Core", "Database", "brainfile.xml")
OUT = os.path.join(SRC, "AmigaVirusScan.Core", "Database", "virus-pages.txt")
INDEX = "https://vht-dk.dk/amiga/desc/virus.htm"

# The index leads Saddam 1 to the page of the variant that calls itself req.library. As l/Disk-Validator, the
# usual form, the same virus (1,848 bytes) has a page of its own that describes just that.
CHOSEN = {("file", "Saddam 1"): "txt/diskvalidator.htm"}


def plain(name, brackets=True):
    """The letters and digits of a name, for comparing."""
    name = name.lower()
    if not brackets:
        name = re.sub(r"\[.*?\]|\(.*?\)", "", name)
    name = re.sub(r"\bvirus\b", "", name)
    name = re.sub(r"\bv(?=\d)", "", name)
    return re.sub(r"[^a-z0-9]", "", name)


def read_database_pages():
    """The pages the boot block database names in its notes, by the name of the virus."""
    with open(DATABASE, encoding="utf-8-sig") as file:
        text = file.read()
    pages = {}
    for block in re.findall(r"(?s)<Bootblock>(.*?)</Bootblock>", text):
        name = re.search(r"(?s)<Name>(.*?)</Name>", block)
        # Two of the addresses end in a full stop that belongs to the sentence.
        page = re.search(r"(?i)vht-dk\.dk/amiga/desc/(txt/[^\s<]+?\.htm)\b", block)
        if name and page:
            pages[html.unescape(name.group(1)).strip()] = html.unescape(page.group(1))
    return pages


def read_index():
    """The lines of the index: name, kind, page."""
    with urllib.request.urlopen(INDEX, timeout=60) as reply:
        text = reply.read().decode("latin-1")
    lines = []
    for row in re.split(r"(?i)<tr\b", text)[1:]:
        pages = set(re.findall(r'(?i)href="(txt/[^"]+)"', row))
        cells = [re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", cell.split(">", 1)[-1]))).strip()
                 for cell in re.split(r"(?i)<td\b", row)[1:]]
        cells = [cell for cell in cells if cell]
        if len(pages) == 1 and len(cells) >= 2:
            lines.append((cells[0], "boot" if "boot" in cells[1].lower() else "file", pages.pop()))
    return lines


def read_names():
    """The names the programs can print, each with its kind."""
    names = []
    # "oem" is the letter set of the Windows console, which is what the program writes in.
    for command in ("library", "database"):
        text = subprocess.run([CLI, command, "--viruses"], capture_output=True, check=True, encoding="oem").stdout
        for line in text.splitlines():
            if not line.strip():
                continue
            parts = re.split(r"\s{2,}", line.strip(), maxsplit=1)
            boot = command == "database" or "boot" in parts[0].lower()
            names.append(("boot" if boot else "file", parts[-1]))
    return sorted(set(names), key=lambda n: (n[0], n[1].lower(), n[1]))


def main():
    lines = read_index()
    by_name = [{}, {}, {}]
    for name, kind, page in lines:
        by_name[0].setdefault((kind, plain(name)), set()).add(page)
        by_name[1].setdefault((kind, plain(name, False)), set()).add(page)
        for any_kind in ("boot", "file"):
            by_name[2].setdefault((any_kind, plain(name)), set()).add(page)

    given = read_database_pages()
    names = read_names()
    found, missing = [], []
    for kind, name in names:
        page = given.get(name) if kind == "boot" else None
        for step, table in enumerate(by_name if page is None else ()):
            key = plain(name, step != 1)
            pages = table.get((kind, key), ()) if key else ()
            if pages:
                page = CHOSEN.get((kind, name)) or ( next(iter(pages)) if len(pages) == 1 else None)
                break
        if page:
            found.append(kind + "\t" + name + "\t" + page)
            if name not in given and step == 2 and "--loose" in sys.argv:
                print("   under another kind:", kind, name, "->", page)
        else:
            missing.append((kind, name))

    with open(OUT, "w", encoding="utf-8", newline="\n") as out:
        out.write("# Virus names and their pages in the Amiga Virus Encyclopedia of Virus Help Team,\n"
                  "# below https://vht-dk.dk/amiga/desc/ - made by src/eng/make-virus-pages.py\n")
        out.write("\n".join(found) + "\n")
    for kind in ("boot", "file"):
        print(kind, sum(f.startswith(kind) for f in found), "of", sum(n[0] == kind for n in names))
    if "--missing" in sys.argv:
        for kind, name in missing:
            print("  ", kind, name)


if __name__ == "__main__":
    main()
