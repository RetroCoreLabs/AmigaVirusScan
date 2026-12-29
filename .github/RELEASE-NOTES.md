Finds viruses in disk images of Amiga floppies and hard disks, in the boot block and in the files, and removes boot block viruses.

![The window after a scan of six example disk images.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/window-light.png)

## Download

For Windows, Linux and the Mac, 64-bit. Each program is **one file**.

| File | What it is |
|---|---|
| `AmigaVirusScan-win-x64.exe` | the window program for Windows |
| `amigavirusscan-cli-win-x64.exe` | the command-line program for Windows |
| `AmigaVirusScan-linux-x64.tar.gz` | the window program for Linux, with an installer for the application menu |
| `amigavirusscan-cli-linux-x64.tar.gz` | the command-line program for Linux |
| `AmigaVirusScan-osx-arm64.zip` | the window program for a Mac with Apple silicon |
| `amigavirusscan-cli-osx-arm64.tar.gz` | the command-line program for a Mac with Apple silicon |
| `AmigaVirusScan-osx-x64.zip` | the window program for a Mac with an Intel processor |
| `amigavirusscan-cli-osx-x64.tar.gz` | the command-line program for a Mac with an Intel processor |
| `SHA256SUMS.txt` | the checksum of each file |

The programs are not signed, so Windows may warn at the first start: choose *More info*, then *Run anyway*.
A Mac refuses to open them until you type one command: [how to start it on a Mac, and on Linux](https://retrocorelabs.github.io/AmigaVirusScan/src/docs/GET-STARTED/#mac).

## New in this version

- **Linux and the Mac**, beside Windows.
- **Open a disk in a tab:** go through its folders, read a file as text or hex, and copy files or the whole disk to the PC.
- **A Directory tree** in the side panel, from the folder you added down to each file on a disk.
- **A link for each virus found**, to its page in the Amiga Virus Encyclopedia of Virus Help Team.
- **Files scrambled by the Saddam virus** are unscrambled in memory and checked. They were reported as damaged before.
- **Extended ADF images** of copy-protected disks have their boot block checked. They were refused before.
- Every list can be sorted by its headings, and every column made wider or narrower.
- A folder that cannot be read, or a drive that is gone, no longer stops the other disks from being scanned.

![The tab of an opened disk: its folders, the files of one folder, and an infected file shown below.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/disk.png)

## What it does

- Checks one image or a whole collection (`.adf`, `.adz`, `.hdf`) without starting any of them.
- Knows 3,078 boot blocks by name, 352 of them viruses, and looks at what unknown boot code does.
- Checks every file on a disk with `xvs.library`, the library Amiga virus killers use. It is not part of the download: the program gets it from Aminet when you say yes.
- Replaces an infected boot block with a standard one. The old one is saved first.
- Takes viruses out of infected programs, and deletes files that are nothing but a virus when you say so. The image as it was is always kept.

![A disk with two infected files, named with their virus.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/infected-files.png)

![The command-line program scans five disks and repairs one.](https://raw.githubusercontent.com/RetroCoreLabs/AmigaVirusScan/TAG/src/docs/images/readme/terminal.png)

## What it does not do

- Some infected files cannot be repaired. They are named and stay as they are.
- Packed files (`.lha`, `.lzx`, `.dms`, PowerPacker) are not opened.
- PFS and SFS partitions are not checked.
- Some viruses and trojans are missed: *no virus found* does not mean *safe*.

[Get started](https://retrocorelabs.github.io/AmigaVirusScan/src/docs/GET-STARTED/) · [All guides](https://retrocorelabs.github.io/AmigaVirusScan/)
