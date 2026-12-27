#!/usr/bin/env python3
"""Makes the pictures of the window program that the README and the guides show.

    python src/eng/make-pictures.py

Needs Windows, the .NET SDK and Pillow (pip install pillow). Nothing appears on the desktop: the
pictures come from the test WindowPictures, which draws the window in memory. This script

  1. makes a folder of example disk images: one ordinary disk and one for most of the verdicts.
     (The test adds a disk with files on it, two of them "infected": they hold a word that the
     stand-in virus library of the tests calls a virus.)
     The "infected" one is NOT a live virus. It holds only the run of bytes by which the database
     recognises the SCA virus, with no code that could start;
  2. shows that folder under a free drive letter while the test runs, because the window prints
     the folder of each image and the picture must not show one person's disk;
  3. draws a title bar with the program's icon and name round each picture, as Windows does.

The results go to src/docs/images/readme. Look at them before committing.
"""
import base64
import os
import shutil
import string
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw, ImageFont

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(SRC, "docs", "images", "readme")
ICON = os.path.join(SRC, "AmigaVirusScan.Desktop", "Assets", "AmigaVirusScan-512.png")
IMAGE_SIZE = 901120

# test picture -> file in the documentation
WANTED = {
    "Light-list": "window-light.png",
    "RetroDark-list": "window-dark.png",
    "Light-question": "repair-question.png",
    "Light-settings": "settings.png",
    "Light-infected-files": "infected-files.png",
    "Light-library": "library-question.png",
}


def checksum(block):
    """The boot block checksum: add with the carry put back, then complement."""
    total = 0
    for i in range(0, 1024, 4):
        if i != 4:
            total += int.from_bytes(block[i:i + 4], "big")
            total = (total & 0xFFFFFFFF) + (total >> 32)
    return (~total) & 0xFFFFFFFF


def disk(folder, name, code=b"", standard=False):
    block = bytearray(1024)
    block[0:4] = b"DOS\0"
    if standard:
        # Commodore's Kickstart 1.x boot code; docs/DETECTION-AND-REPAIR.md lists it.
        block[8:12] = (880).to_bytes(4, "big")
        code = bytes.fromhex("43FA00184EAEFFA04A80670A20402068001670004E7570FF60FA") + b"dos.library"
    block[12:12 + len(code)] = code
    if code:
        block[4:8] = checksum(block).to_bytes(4, "big")
    with open(os.path.join(folder, name), "wb") as f:
        f.write(block + bytes(IMAGE_SIZE - 1024))


def database_run(wanted):
    """The run of bytes by which searchbrain.xml recognises a boot block."""
    tree = ET.parse(os.path.join(SRC, "AmigaVirusScan.Core", "Database", "searchbrain.xml"))
    for record in tree.getroot():
        if record.findtext("Name") == wanted:
            return base64.b64decode(record.findtext("Recog"))
    sys.exit(f"searchbrain.xml has no record '{wanted}'")


def make_disks(folder):
    os.makedirs(folder)
    disk(folder, "Workbench.adf", standard=True)
    disk(folder, "Utilities 3.adf", code=database_run("SCA Virus"))
    disk(folder, "Letters 1989.adf")
    # A loader that only reads the disk: jsr DoIO(a6); rts
    disk(folder, "Space game.adf", code=bytes.fromhex("4EAEFE384E75"))
    # Sets CoolCapture and overwrites the DoIO address, then rts: what the behaviour rule looks for.
    disk(folder, "Club disk 14.adf", code=bytes.fromhex("2D7C0007EC00002E2D48FE3A4E75"))


def frame(source, target):
    """Draws a title bar and a border round a picture of a window's inside."""
    inside = Image.open(source).convert("RGB")
    bar, edge = 34, 1
    dark = sum(inside.getpixel((3, 3))) < 384
    back, ink, line = ((32, 32, 32), (240, 240, 240), (70, 70, 70)) if dark else ((243, 243, 243), (25, 25, 25), (170, 170, 170))
    whole = Image.new("RGB", (inside.width + 2 * edge, inside.height + bar + edge), line)
    whole.paste(back, (edge, edge, inside.width + edge, bar))
    whole.paste(inside, (edge, bar))
    icon = Image.open(ICON).convert("RGBA").resize((18, 18), Image.LANCZOS)
    whole.paste(icon, (10, 8), icon)
    draw = ImageDraw.Draw(whole)
    draw.text((36, 9), "AmigaVirusScan", font=ImageFont.truetype("segoeui.ttf", 13), fill=ink)
    x, y = whole.width - 24, 17
    draw.line((x - 5, y - 5, x + 5, y + 5), fill=ink)
    draw.line((x - 5, y + 5, x + 5, y - 5), fill=ink)
    draw.rectangle((x - 51, y - 5, x - 41, y + 5), outline=ink)
    draw.line((x - 97, y, x - 87, y), fill=ink)
    whole.save(target, optimize=True)


def main():
    work = tempfile.mkdtemp(prefix="avs-pictures-")
    letter = None
    try:
        make_disks(os.path.join(work, "disks", "Amiga"))
        free = [c for c in string.ascii_uppercase[25:3:-1] if not os.path.exists(c + ":\\")]
        letter = free[0] + ":"
        subprocess.run(["subst", letter, os.path.join(work, "disks")], check=True)
        pictures = os.path.join(work, "pictures")
        env = dict(os.environ, AMIGAVIRUSSCAN_PICTURES=pictures, AMIGAVIRUSSCAN_PICTURE_DISKS=letter + "\\Amiga")
        subprocess.run(["dotnet", "test", "tests/AmigaVirusScan.Desktop.Tests", "-c", "Release", "-nodeReuse:false",
                        "--filter", "FullyQualifiedName~WindowPictures"], cwd=SRC, env=env, check=True)
        os.makedirs(OUT, exist_ok=True)
        for name, target in WANTED.items():
            frame(os.path.join(pictures, name + ".png"), os.path.join(OUT, target))
            print("wrote", target)
    finally:
        if letter:
            subprocess.run(["subst", letter, "/d"], check=False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
