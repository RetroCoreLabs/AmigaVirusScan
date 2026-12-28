Finds viruses in disk images of Amiga floppies and hard disks, in the boot block and in the files, and removes boot block viruses.

![The window after a scan of six example disk images.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/window-light.png)

## Download

For 64-bit Windows. Each program is **one file**, with nothing to install.

| File | What it is |
|---|---|
| `AmigaVirusScan-win-x64.exe` | the window program |
| `amigavirusscan-cli-win-x64.exe` | the command-line program |
| `SHA256SUMS.txt` | the checksum of both |

The programs are not signed, so Windows may warn at the first start: choose *More info*, then *Run anyway*.

## What it does

- Checks one image or a whole collection (`.adf`, `.adz`, `.hdf`) without starting any of them.
- Knows 3,078 boot blocks by name, 352 of them viruses, and looks at what unknown boot code does.
- Checks every file on a disk with `xvs.library`, the library Amiga virus killers use. It is not part of the download: the program gets it from Aminet when you say yes.
- Replaces an infected boot block with a standard one. The old one is saved first.

![A disk with two infected files, named with their virus.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/infected-files.png)

![The command-line program scans five disks and repairs one.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/terminal.png)

## What it does not do

- Infected files are named, not repaired.
- Packed files (`.lha`, `.lzx`, `.dms`, PowerPacker) are not opened.
- PFS and SFS partitions are not checked.
- Some viruses and trojans are missed: *no virus found* does not mean *safe*.

[Get started](https://retrocorelabs.github.io/AmigaVirusScan/src/docs/GET-STARTED/) · [All guides](https://retrocorelabs.github.io/AmigaVirusScan/)
