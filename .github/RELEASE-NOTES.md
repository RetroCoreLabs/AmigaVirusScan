Finds viruses in disk images of Amiga floppies and hard disks, in the boot block and in the files, and removes them. Checks the files in LhA and LZX archives and on packed floppies (`.dms`) too.

![The window after a scan of seven example disk images.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/window-light.png)

## Download

For Windows, Linux and the Mac, 64-bit. Each program is **one file**.

| File | What it is |
|---|---|
| `AmigaVirusScan.Desktop-win-x64.exe` | the window program for Windows |
| `amigavirusscan-win-x64.exe` | the command-line program for Windows |
| `AmigaVirusScan.Desktop-linux-x64.tar.gz` | the window program for Linux, with an installer for the application menu |
| `amigavirusscan-linux-x64.tar.gz` | the command-line program for Linux |
| `AmigaVirusScan.Desktop-osx-arm64.zip` | the window program for a Mac with Apple silicon |
| `amigavirusscan-osx-arm64.tar.gz` | the command-line program for a Mac with Apple silicon |
| `AmigaVirusScan.Desktop-osx-x64.zip` | the window program for a Mac with an Intel processor |
| `amigavirusscan-osx-x64.tar.gz` | the command-line program for a Mac with an Intel processor |
| `SHA256SUMS.txt` | the checksum of each file |

The programs are not signed, so Windows may warn at the first start: choose *More info*, then *Run anyway*.
A Mac refuses to open them until you type one command: [how to start it on a Mac, and on Linux](https://retrocorelabs.github.io/AmigaVirusScan/src/docs/GET-STARTED/#mac).

## New in this version

**The programs have new file names.** What the window shows is still *AmigaVirusScan*; settings and the virus library stay where they are.

| | Up to version 0.6.0 | Now |
|---|---|---|
| Command-line program | `amigavirusscan-cli` | `amigavirusscan` |
| Window program | `AmigaVirusScan` | `AmigaVirusScan.Desktop` |

- **Scripts** that start `amigavirusscan-cli` must use the new name.
- **Shortcuts and pinned icons** on Windows must be made again for the new file.
- **Do not put the new `amigavirusscan.exe` in the folder of an old `AmigaVirusScan.exe`:** to Windows they are the same name.
- On Linux, run `install.sh` again: it replaces the old program and its menu entry.

**The question before a repair names every infected file.** It named the first 15 before. A long list scrolls. The questions before deleting
and unscrambling files do the same.

Since version 0.6.0 **files packed by Rob Northen's program are opened.** Many games use it. Such a file is unpacked in memory and checked, as files packed
by PowerPacker already were. In a collection of 5,484 WHDLoad archives 40,499 packed files are now checked, up from 16,911.
4,819 stay closed: most are packed by Imploder or XPK, or have a password.

Since version 0.5.0 **packed floppies and files are opened:**

- `.dms` floppies are added and scanned like other disks, boot block and files. They open in a tab too, and are never changed.
- A file packed by PowerPacker is unpacked in memory and checked.
- The report says how many files are packed in a way that is not opened.

**Damaged files are named.** A file on a damaged floppy can have blocks of another file in it. It is checked, and shown as
*damaged*: a virus that lay in the lost part is not found.

Since version 0.4.0 **LhA and LZX archives are checked**, for example a folder of WHDLoad games:

- Add `.lha` or `.lzx` files or a folder of them, and press Scan. Every file inside is checked.
- Archives and floppy images inside an archive, or among the files of a disk, are opened and checked too, with their boot blocks.
- An archive opens in a tab like a disk: read its files and copy them to the PC. It is never changed.

![An archive is scanned; the tree shows an infected file on a disk image inside it.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/archive.png)

**Damaged floppies are read better:** one bad place in a folder no longer hides the other files in it, and the program says
when files are missing. Two files of one name in one folder are both checked.

Since version 0.3.0 **infected files can be repaired**, on floppy and hard disk images:

- A virus attached to a program is taken out, and the program stays. Of 633 such files in a research collection, 616 came out clean.
- A file that is nothing but a virus is deleted, but only when you choose that: *Repair and delete* in the window, `--delete-viruses` on the command line.
- The program that the BGS9 virus hid, the start-up script that Butonic 3.00 changed, and the blocks that Saddam scrambled on a floppy are put right.
- One file can be unscrambled by itself: right-click it in the list of an opened disk.
- Files on an opened disk can be renamed and deleted: right-click them, or press `F2` and `Delete`.
- A log tells what was changed on which disk, and when. `Ctrl+L` opens it; the command line writes in the same one.
- The question before a repair names the files. The whole image as it was is always kept beside the new one.

If you use the command `repair` in a script: since version 0.3.0 it repairs files too when the virus library is there. `--boot-only` gives the old behaviour.

![The question before infected files are repaired: one is deleted, two are repaired.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/repair-files-question.png)

## What it does

- Checks one image or a whole collection (`.adf`, `.adz`, `.dms`, `.hdf`, `.lha`, `.lzx`) without starting any of them.
- Knows 3,078 boot blocks by name, 352 of them viruses, and looks at what unknown boot code does.
- Checks every file on a disk with `xvs.library`, the library Amiga virus killers use. It is not part of the download: the program gets it from Aminet when you say yes.
- Replaces an infected boot block with a standard one. The old one is saved first.
- Takes viruses out of infected programs, and deletes files that are nothing but a virus when you say so. The image as it was is always kept.

![A disk with two infected files, named with their virus.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/infected-files.png)

![The command-line program scans five disks and repairs one.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/terminal.png)

## What it does not do

- Some infected files cannot be repaired. They are named and stay as they are.
- Infected files in an archive are named, not removed.
- Files packed by Imploder or XPK, or with a password, are not opened. A virus inside one is not found.
- PFS and SFS partitions are not checked.
- Some viruses and trojans are missed: *no virus found* does not mean *safe*.

[Get started](https://retrocorelabs.github.io/AmigaVirusScan/src/docs/GET-STARTED/) · [All guides](https://retrocorelabs.github.io/AmigaVirusScan/)
