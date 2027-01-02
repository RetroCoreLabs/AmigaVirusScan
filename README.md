<p align="center">
  <img src="src/AmigaVirusScan.Desktop/Assets/AmigaVirusScan-512.png" width="160" alt="AmigaVirusScan logo: a red floppy disk with a shield and a tick on it.">
</p>

# AmigaVirusScan

**AmigaVirusScan is a pair of programs for Windows, Linux and the Mac that find viruses in disk images of Amiga floppies and hard disks, in the boot block and in the files, and remove boot block viruses.**

[![build](https://github.com/RetroCoreLabs/AmigaVirusScan/actions/workflows/build.yml/badge.svg)](https://github.com/RetroCoreLabs/AmigaVirusScan/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/RetroCoreLabs/AmigaVirusScan)](https://github.com/RetroCoreLabs/AmigaVirusScan/releases)
[![licence](https://img.shields.io/github/license/RetroCoreLabs/AmigaVirusScan)](LICENSE)
[![downloads](https://img.shields.io/github/downloads/RetroCoreLabs/AmigaVirusScan/total)](https://github.com/RetroCoreLabs/AmigaVirusScan/releases)

[Programs](#the-programs) · [Quick start](#quick-start) · [Verdicts](#what-it-tells-you) · [Repair](#what-a-repair-does) · [Checking files](#checking-files) · [About Amiga viruses](#about-amiga-viruses)

[Get started](src/docs/GET-STARTED.md) · [Releases](https://github.com/RetroCoreLabs/AmigaVirusScan/releases) · [Documentation site](https://retrocorelabs.github.io/AmigaVirusScan/) · [Source on GitHub](https://github.com/RetroCoreLabs/AmigaVirusScan)

## The programs

| Program | What it is | Where it runs | Guide |
|---|---|---|---|
| [**AmigaVirusScan.Desktop**](#the-window-program) (`AmigaVirusScan.exe`) | Opens a window of its own: drop disk images or a folder on it, press Scan, see every disk's verdict and infected files, look at the boot block, repair, rename and delete files | Windows, Linux, Mac; 64-bit | [Window program](src/docs/WINDOW-PROGRAM.md) · [README](src/AmigaVirusScan.Desktop/README.md) |
| [**AmigaVirusScan.Cli**](#the-command-line-program) (`amigavirusscan-cli.exe`) | Runs inside a terminal or a script: checks one image or whole folders, repairs, and says the result in its exit code | Windows, Linux, Mac; 64-bit | [Command line](src/docs/COMMAND-LINE.md) · [README](src/AmigaVirusScan.Cli/README.md) |

Both use the same scanning code, so they always agree about a disk. Each is a single file with
everything inside, the list of known boot blocks included.

### The window program

AmigaVirusScan with seven example images: one with an infected boot block, two with infected files, one suspicious.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="src/docs/images/readme/window-dark.png">
  <img alt="The AmigaVirusScan window. A list shows six disk images with their verdicts; below it is a report on the selected disk with its checksum, what its boot code does, and a hex dump." src="src/docs/images/readme/window-light.png">
</picture>

A disk with infected files: each one is named, with its virus.

![A disk with two infected files is selected; the list shows their names and the virus.](src/docs/images/readme/infected-files.png)

The Directory tree in the side panel goes from the folder you added down to each file on a disk:

![The window with the Directory tree in the side panel: a folder, the disks in it, and one disk opened down to an infected file.](src/docs/images/readme/directory.png)

Open a disk to go through its folders, read a file as text or hex, and copy files to the PC. A right-click on a file
renames, deletes or unscrambles it:

![The tab of an opened disk: its folders left, the files of one folder right, and the right-click menu with Copy to PC, Copy whole disk, Rename, Delete and Unscramble.](src/docs/images/readme/disk-menu.png)

A repair asks first, and says what it will change:

![The question before a repair, with the buttons Install standard boot block, Remove boot code and Cancel.](src/docs/images/readme/repair-question.png)

A log keeps what was changed on which disk, and where the old image is:

![The Log tab with four entries: files deleted, a file renamed, a virus taken out and a boot block replaced.](src/docs/images/readme/log.png)

It comes with light and dark themes, and one that looks like Workbench:

![The window in the blue, white and orange of Workbench 1.3.](src/docs/images/readme/window-workbench.png)

### The command-line program

Five example disks are scanned, and the one with the SCA virus is repaired:

![A terminal with the output of the scan and repair commands.](src/docs/images/readme/terminal.png)

## Why it exists

Floppies that were passed around in the late 1980s and early 1990s often carried a virus, and
nobody noticed. When such a floppy is copied into a disk image, the virus is copied with it. Start
the image in an emulator, or write it back to a real floppy, and the virus is running again and
writes itself onto the next disk it can reach.

Other viruses sit in the files: attached to a program, or posing as one. Those are found on floppies
and hard disks alike, and a look at the boot block does not show them.

The classic virus killers run on the Amiga itself, one disk at a time. AmigaVirusScan reads the
images on a PC, a whole collection at once, without starting any of them.

## What you can use it for

- **Check a whole collection** - point it at a folder of `.adf`, `.hdf`, `.lha` and `.lzx` files and get one verdict for each disk.
- **Check LhA and LZX archives** - every file in a `.lha` or `.lzx` file is checked without unpacking it to the PC first, also what is in the disk images and archives inside it.
- **Check packed floppies and files** - `.dms` floppies, and files packed by PowerPacker. After version 0.5.0 also files packed by Rob Northen's program, which many games use.
- **Check the files on a disk** - every file on a floppy or hard disk is checked with the virus library that Amiga virus killers use. Each infected file is named.
- **Look at the files and get them out** - open a disk in the window, read a file as text or hex, and copy files, folders or the whole disk to the PC.
- **Rename and delete files** - on floppy and hard disk images, from the list of an opened disk.
- **Clean an infected image** - a boot block virus is replaced by Commodore's standard boot block, and viruses are taken out of files. What was there before is saved first.
- **Look up what was changed** - a log lists every repair, deleted, renamed and unscrambled file, and replaced boot block, with the time.
- **See what a boot block is** - 3,078 boot blocks are known by name: viruses, game loaders, intros, utilities.
- **Judge an unknown boot block** - the machine code is searched for the two things a boot block virus does: survive a reset, and write to disks.
- **Find damaged blocks** - blocks that the Lamer Exterminator virus has overwritten are listed.
- **Use it in scripts** - JSON output, and an exit code that says if something was found.

## What it tells you

Each image gets one verdict:

| Verdict | Meaning |
|---|---|
| **Clean** | Commodore's standard boot block, byte for byte. Nothing else can be in it. |
| **Not bootable** | No boot code, or the Kickstart ROM would refuse to run it (wrong checksum, or not an AmigaDOS disk). Nothing in it can start by itself. |
| **Known** | A boot block known by name that is not a virus: a game loader, an intro, a utility. |
| **Unknown** | Boot code that is not known and does not behave like a virus. Most likely a game or demo loader. |
| **Suspicious** | Boot code that is not known, and that both arranges to survive a reset and can change disks. |
| **Virus** | A virus known by name, in the boot block or in a file on the disk. |

A hard disk has no floppy boot block. It gets **Virus**, **No virus** or **Not checked**.

## Checking files

The boot block check is built in. Checking files needs one more thing: `xvs.library`, the Amiga virus
library by Georg Wittmann, Alex van Niel and Jan Erik Olausen. It knows 883 viruses. It is their work
and not part of this program, so the program downloads it from
[Aminet](https://aminet.net/package/util/virus/xvslibrary) when you say yes: the window asks at the
first start, the command-line program does it with `library download` (103 KB, once).

The library is Amiga machine code. It runs unchanged on an emulated 68020 processor inside
AmigaVirusScan, where it can reach nothing on your PC. [How that works](src/docs/DETECTION-AND-REPAIR.md#12-viruses-in-files).

A repair takes viruses out of files too: [what a repair does](#what-a-repair-does).

## What a repair does

**The boot block.** Only the first 1024 bytes of the image file change. The old boot block is saved beside
the image as `<name>.bootblock.bak`, and the new one is read back and compared after writing.

- **A normal AmigaDOS disk** (Workbench, a utility disk) is fully restored: a standard boot block
  is what it had before the virus.
- **A disk with its own boot code** (many games) lost that code when the virus wrote itself over
  it. The repair removes the virus; it cannot bring the game's loader back. That has to come from
  a clean copy of the same disk (`extract` its boot block, then `repair --from`).
- By default only *Virus* and *Suspicious* boot blocks are replaced. `--force` replaces any.

**Files on the disk.** The program names every file and what happens to it before it changes anything:

- **A virus attached to a program** is taken out, and the program stays. Of 633 such files in a research
  collection, 616 came out clean.
- **A file that is nothing but a virus** can only be deleted. That is a choice of its own: the button
  *Repair and delete*, or `--delete-viruses` on the command line.
- **What the virus changed on the disk** is put back when it can be: the program that BGS9 hid and took the
  place of, the line that Butonic 3.00 put in the start-up script, and blocks that Saddam scrambled.
- **The whole image as it was** is always kept, as `<name>.before-repair.bak`.

**A log** tells afterwards what was changed on which disk, and when: [the log of changes](src/docs/WINDOW-PROGRAM.md#the-log-of-changes).
In the window you can also [rename and delete files](src/docs/WINDOW-PROGRAM.md#renaming-and-deleting-files) on an opened disk.

[How that works](src/docs/DETECTION-AND-REPAIR.md#126-repairing-files).

## Status

Version 0.5.0: [download](https://github.com/RetroCoreLabs/AmigaVirusScan/releases/latest).

- It knows 3,078 boot blocks by name, 352 of them viruses.
- The check for unknown viruses was measured on the 3,564 sample boot blocks of Amiga Bootblock
  Reader. On its own, without the list of names, it flags 61% of the 383 viruses among them and
  2.9% of the 3,003 other known boot blocks.
- A collection of 1,219 floppy images with 32,775 readable files is checked in 10 to 20 seconds. Ten
  infected files were found on five of the disks.
- A collection of 5,484 WHDLoad archives (`.lha` and `.lzx`, 6 GB) with 423,950 files was checked. One archive had
  infected files. 68 files could not be read, because they lie on damaged floppy images. 40,499 packed files
  were unpacked and checked too (16,911 by version 0.5.0); 4,819 files packed in other ways were not.
- Six infected floppies were repaired and then started in an emulated Amiga 500. Each showed the same as before the repair.
- In a research collection of Amiga viruses, 1,214 infected files were recognised under 258 names.
  Some files called trojans there were not, so *no virus found* does not mean *safe*.
- No infected hard disk image has been available to try it on. Hard disks are tested with images made
  by the tests.
- 340 automatic tests on Windows: 220 for the scanner, 28 for the command line, 92 for the window. They run on Linux
  and the Mac too, apart from the few that are about one system.

## How this code was written

The code in this repository was written with the help of AI. Ronny Hansen directs the work and is
responsible for what is in the repository. We say so plainly so you know what you are using.

## Prerequisites

To run the finished programs: 64-bit Windows, Linux with a desktop (none is needed for the command-line program), or a
Mac. Nothing else has to be installed. To build them:

| # | Requirement | Needed for | How to check |
|---|---|---|---|
| P1 | .NET SDK 11.0.101 or a later 11.0 version (`src/global.json`) | building everything | `dotnet --version` |
| P2 | The packages of [RetroFrame](https://github.com/RetroCoreLabs/RetroFrame), [RetroIO](https://github.com/RetroCoreLabs/RetroIO) and [RetroCore](https://github.com/RetroCoreLabs/RetroCore) | building everything; [how to make them](.github/CONTRIBUTING.md#packages-from-three-other-repositories) | `dotnet restore` in `src` ends without an error |

## Quick start

Download from the [latest release](https://github.com/RetroCoreLabs/AmigaVirusScan/releases/latest). Each
program is one file with nothing to install. The steps below are for Windows; Get started has those for
[Linux](src/docs/GET-STARTED.md#linux) and the [Mac](src/docs/GET-STARTED.md#mac).

- **The window:** start `AmigaVirusScan-win-x64.exe`, answer *Download* when it asks about the virus
  library, drop a folder of disk images on it and press `Scan`.
- **A terminal**, in the folder with the download:

```powershell
.\amigavirusscan-cli-win-x64.exe library download
.\amigavirusscan-cli-win-x64.exe scan "$HOME\Documents\Amiga" -r
```

The programs are not signed, so Windows may warn at the first start: choose *More info*, then *Run anyway*.

[Get started](src/docs/GET-STARTED.md) goes on from here: reading the result, cleaning a disk, and
the window program.

## Building from source

Everything is under `src/`; run `dotnet` from there. The packages of the three other repositories
come first (P2 above). From an empty folder:

```powershell
git clone https://github.com/RetroCoreLabs/RetroFrame.git
git clone https://github.com/RetroCoreLabs/RetroIO.git
git clone https://github.com/RetroCoreLabs/RetroCore.git
git clone https://github.com/RetroCoreLabs/AmigaVirusScan.git
.\AmigaVirusScan\src\eng\pack-siblings.ps1 -From . -Output feed
dotnet nuget update source local --source "$PWD\feed" --configfile AmigaVirusScan\src\nuget.config
cd AmigaVirusScan\src
.\build.ps1
```

On Linux and the Mac the same commands work in PowerShell 7 (`pwsh`), with `/` in place of `\`.
`build.ps1` builds everything, runs the tests and makes the two programs for the system it runs on, in
`src/publish`. Each is one file with everything embedded; the script fails if anything else comes out. The GitHub builds
and the releases run the same script. `.\build.ps1 -SkipTests` leaves the tests out.

Three tests run the scanner over a collection of real boot blocks: the 3,564 sample files of
Amiga Bootblock Reader, which include live viruses and are not part of this repository. They
run when the environment variable `AMIGAVIRUSSCAN_TEST_DATA` names the folder that holds the
`*.abb` files, and skip themselves otherwise. In the same way, `AMIGAVIRUSSCAN_VIRUS_LIBRARY` names
a folder with the downloaded `xvslibrary.lha` for the tests that run the real library, and
`AMIGAVIRUSSCAN_FILE_SAMPLES` a folder of infected files for the one that measures it.

## Repository layout

| Folder | What is in it |
|---|---|
| `src/AmigaVirusScan.Core` | the engine: image reader, checksum, database, code analysis, repair, and the check of files with the Amiga virus library |
| `src/AmigaVirusScan.Cli` | the command-line program |
| `src/AmigaVirusScan.Desktop` | the window program (Avalonia, on the shared RetroFrame package) |
| `src/tests` | NUnit tests, one project for each of the three above |
| `src/docs` | the guides |
| `src/docs-site` | the settings of the documentation site |
| `src/packaging` | what a Mac app and a Linux menu entry need: icons and settings |
| `src/eng` | scripts: the files of a release, documentation checks, the site's page tree, the pictures |

## Current limitations

- **Not every infected file can be repaired.** Some are cut short or damaged. They are named and stay as they are.
- **Archives are only read.** An infected file in a `.lha` or `.lzx` is named, and the archive stays as it is.
- **Files packed in another way** (Imploder, XPK, or with a password; in version 0.5.0 Rob Northen too) are not unpacked, so a virus
  inside one is not found.
- **Old File System and Fast File System only.** Partitions with PFS or SFS are listed as not checked.
- **Compressed images** (`.adz`, `.adf.gz`) are scanned but not repaired. Unpack them first.
- **Extended ADF files** (copies of copy-protected disks) have their boot block checked, and their files only when
  every track is in the Amiga's normal format. They are not repaired.
- **A new virus can be missed.** The check for unknown code finds 61% of the known viruses when it
  has to do without their names. *Unknown* does not mean *safe*.
- **Linux and the Mac are new.** The tests pass there and both programs start, but they have been used far less than
  on Windows. Only 64-bit PCs and Macs; Linux on ARM has no download.

## About Amiga viruses

The Commodore Amiga was a home computer sold from 1985 to the mid-1990s, and nearly all its
software came on 3.5-inch floppies. When a floppy is put in at start-up, the Amiga reads the first
1024 bytes, the *boot block*, and runs the program in it. A boot block virus is such a program. It
stays in memory when the user presses reset, and writes itself over the boot block of every
writable disk it gets to see. The SCA virus of 1987 is the best-known early one, and hundreds
followed.

Viruses in files came soon after. Some attach themselves to a program and run each time it is
started; some replace a program or hide as one, often with a name nobody can see. These spread on
hard disks too.

More on the individual viruses: Virus Help Team Denmark, <https://www.vht-dk.dk/amiga/>.

## Releases

Get them from the [Releases page](https://github.com/RetroCoreLabs/AmigaVirusScan/releases). A tag `v1.2.3`
builds, tests and publishes these files, with the text of `.github/RELEASE-NOTES.md`; if any step
fails, there is no release.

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

Each is built, tested and started once on its own system, by `.github/workflows/programs.yml`.

```powershell
git tag v1.2.3
git push origin v1.2.3
```

## Documentation

- [Get started](src/docs/GET-STARTED.md) - from nothing to the first cleaned disk
- [The window program](src/docs/WINDOW-PROGRAM.md) - every menu, key and setting
- [The command-line program](src/docs/COMMAND-LINE.md) - every command, option and exit code
- [How detection and repair work](src/docs/DETECTION-AND-REPAIR.md) - down to the byte, with the SCA virus as a worked example
- [The boot block database](src/AmigaVirusScan.Core/Database/README.md) - what it holds and where it comes from

## Contributing

See [CONTRIBUTING.md](.github/CONTRIBUTING.md). Security problems go through
[SECURITY.md](.github/SECURITY.md), never a public issue.

## Acknowledgements

- The list of known boot blocks is the database of **Amiga Bootblock Reader 6.0** by Jason and
  Jordan Smith, <https://github.com/jasonthesmith79/AmigaBootBlockReader>. It is their work.
- Files are checked by **xvs.library** 33.49 by Georg Wittmann, Alex van Niel and Jan Erik Olausen,
  <https://aminet.net/package/util/virus/xvslibrary>. It is free for non-commercial use, is downloaded
  by the user and is not part of this repository or its releases.
- [RetroIO](https://github.com/RetroCoreLabs/RetroIO) reads the Amiga file systems, and
  [RetroCore](https://github.com/RetroCoreLabs/RetroCore) emulates the 68020 processor.
- The pages that describe the viruses, which both programs link to, are the **Amiga Virus
  Encyclopedia** of Virus Help Team Denmark, <https://vht-dk.dk/amiga/desc/virus.htm>.

## Licence

MIT for this project's own code, see [LICENSE](LICENSE). The three database files in
`src/AmigaVirusScan.Core/Database` are **not** covered by it: they belong to the authors of Amiga
Bootblock Reader, whose repository states no licence. If you pass this project on, or build on it,
that is for you to settle with them.
