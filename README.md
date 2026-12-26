<p align="center">
  <img src="src/AmigaVirusScan.Desktop/Assets/AmigaVirusScan-512.png" width="160" alt="AmigaVirusScan logo: a red floppy disk with a shield and a tick on it.">
</p>

# AmigaVirusScan

**AmigaVirusScan is a pair of Windows programs that find and remove boot block viruses in disk images of old Amiga floppies.**

[![build](https://github.com/RetroCoreLabs/AmigaVirusScan/actions/workflows/build.yml/badge.svg)](https://github.com/RetroCoreLabs/AmigaVirusScan/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/RetroCoreLabs/AmigaVirusScan)](https://github.com/RetroCoreLabs/AmigaVirusScan/releases)
[![licence](https://img.shields.io/github/license/RetroCoreLabs/AmigaVirusScan)](LICENSE)
[![downloads](https://img.shields.io/github/downloads/RetroCoreLabs/AmigaVirusScan/total)](https://github.com/RetroCoreLabs/AmigaVirusScan/releases)

[Programs](#the-programs) · [Quick start](#quick-start) · [Verdicts](#what-it-tells-you) · [Repair](#what-a-repair-does) · [About Amiga boot block viruses](#about-amiga-boot-block-viruses)

[Get started](src/docs/GET-STARTED.md) · [Releases](https://github.com/RetroCoreLabs/AmigaVirusScan/releases) · [Documentation site](https://retrocorelabs.github.io/AmigaVirusScan/) · [Source on GitHub](https://github.com/RetroCoreLabs/AmigaVirusScan)

## The programs

| Program | What it is | Where it runs | Guide |
|---|---|---|---|
| [**AmigaVirusScan.Desktop**](#the-window-program) (`AmigaVirusScan.exe`) | Opens a window of its own: drop disk images or a folder on it, press Scan, see every disk's verdict, look at the boot block, repair | Windows, 64-bit | [Window program](src/docs/WINDOW-PROGRAM.md) · [README](src/AmigaVirusScan.Desktop/README.md) |
| [**AmigaVirusScan.Cli**](#the-command-line-program) (`amigavirusscan-cli.exe`) | Runs inside a terminal or a script: checks one image or whole folders, repairs, and says the result in its exit code | Windows, 64-bit | [Command line](src/docs/COMMAND-LINE.md) · [README](src/AmigaVirusScan.Cli/README.md) |

Both use the same scanning code, so they always agree about a disk. Each is a single `.exe` with
everything inside, the list of known boot blocks included.

### The window program

AmigaVirusScan with five example images: one infected, one suspicious, and three with nothing to repair.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="src/docs/images/readme/window-dark.png">
  <img alt="The AmigaVirusScan window. A list shows five disk images with their verdicts; below it is a report on the selected disk with its checksum, what its boot code does, and a hex dump." src="src/docs/images/readme/window-light.png">
</picture>

### The command-line program

```text
> amigavirusscan-cli repair "Utilities 3.adf"
REPAIRED     Utilities 3.adf
             Was: SCA Virus
             Installed the standard Kickstart 1.x boot block (file system flags 0).
             Now: CLEAN: Standard boot block (Kickstart 1.x)
             Old boot block saved in Utilities 3.adf.bootblock.bak

1 image(s): 1 repaired, 0 left alone, 0 failed.
```

## Why it exists

Floppies that were passed around in the late 1980s and early 1990s often carried a virus, and
nobody noticed. When such a floppy is copied into a disk image, the virus is copied with it. Start
the image in an emulator, or write it back to a real floppy, and the virus is running again and
writes itself onto the next disk it can reach.

The classic virus killers run on the Amiga itself, one disk at a time. AmigaVirusScan reads the
images on a PC, a whole collection at once, without starting any of them.

## What you can use it for

- **Check a whole collection** - point it at a folder of `.adf` files and get one verdict for each disk.
- **Clean an infected image** - the virus is replaced by Commodore's standard boot block. The old one is saved first.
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
| **Virus** | A boot block known by name as a virus. |

## What a repair does

A repair changes only the first 1024 bytes of the image file. The old boot block is saved beside
the image as `<name>.bootblock.bak`, and the new one is read back and compared after writing.

- **A normal AmigaDOS disk** (Workbench, a utility disk) is fully restored: a standard boot block
  is what it had before the virus.
- **A disk with its own boot code** (many games) lost that code when the virus wrote itself over
  it. The repair removes the virus; it cannot bring the game's loader back. That has to come from
  a clean copy of the same disk (`extract` its boot block, then `repair --from`).
- By default only *Virus* and *Suspicious* boot blocks are replaced. `--force` replaces any.

## Status

Version 0.1.0. No release has been published yet; [Quick start](#quick-start) builds both programs.

- It knows 3,078 boot blocks by name, 352 of them viruses.
- The check for unknown viruses was measured on the 3,564 sample boot blocks of Amiga Bootblock
  Reader. On its own, without the list of names, it flags 61% of the 383 viruses among them and
  2.9% of the 3,003 other known boot blocks.
- 117 automatic tests: 77 for the scanner, 15 for the command line, 25 for the window.

## How this code was written

The code in this repository was written with the help of AI. Ronny Hansen directs the work and is
responsible for what is in the repository. We say so plainly so you know what you are using.

## Prerequisites

To run the finished programs: 64-bit Windows, nothing else. To build them:

| # | Requirement | Needed for | How to check |
|---|---|---|---|
| P1 | .NET SDK 11.0.101 or a later 11.0 version (`src/global.json`) | building everything | `dotnet --version` |
| P2 | The [RetroFrame](https://github.com/RetroCoreLabs/RetroFrame) packages | the window program only; [how to make them](.github/CONTRIBUTING.md#the-window-program-needs-retroframe) | `dotnet restore` finds `RetroFrame.Avalonia` |

## Quick start

The command-line program needs only the .NET SDK. This builds it and checks a folder of disk images:

```powershell
git clone https://github.com/RetroCoreLabs/AmigaVirusScan.git
cd AmigaVirusScan/src
dotnet publish AmigaVirusScan.Cli -c Release -r win-x64 -o publish -nodeReuse:false
.\publish\amigavirusscan-cli.exe scan "$HOME\Documents\Amiga" -r
```

[Get started](src/docs/GET-STARTED.md) goes on from here: reading the result, cleaning a disk, and
the window program.

## Building from source

Everything is under `src/`; run `dotnet` from there. The window program needs the RetroFrame
packages first (P2 above).

```powershell
cd src
dotnet build -c Release -nodeReuse:false
dotnet test -c Release --no-build -nodeReuse:false

# one single .exe each, into src/publish
dotnet publish AmigaVirusScan.Cli -c Release -r win-x64 -o publish -nodeReuse:false
dotnet publish AmigaVirusScan.Desktop -c Release -r win-x64 -o publish -nodeReuse:false
```

Three tests run the scanner over a collection of real boot blocks: the 3,564 sample files of
Amiga Bootblock Reader, which include live viruses and are not part of this repository. They
run when the environment variable `AMIGAVIRUSSCAN_TEST_DATA` names the folder that holds the
`*.abb` files, and skip themselves otherwise.

## Repository layout

| Folder | What is in it |
|---|---|
| `src/AmigaVirusScan.Core` | the engine: image reader, checksum, database, code analysis, repair |
| `src/AmigaVirusScan.Cli` | the command-line program |
| `src/AmigaVirusScan.Desktop` | the window program (Avalonia, on the shared RetroFrame package) |
| `src/tests` | NUnit tests, one project for each of the three above |
| `src/docs` | the guides |
| `src/docs-site` | the settings of the documentation site |
| `src/eng` | scripts: documentation checks, the site's page tree, the pictures |

## Current limitations

- **Boot blocks only.** Viruses that attach themselves to program files are not looked for.
- **Compressed images** (`.adz`, `.adf.gz`) are scanned but not repaired. Unpack them first.
- **Extended ADF files** (raw track data) are refused: their first 1024 bytes are not the boot block.
- **A new virus can be missed.** The check for unknown code finds 61% of the known viruses when it
  has to do without their names. *Unknown* does not mean *safe*.
- **Windows only.** No other system has been tested.

## About Amiga boot block viruses

The Commodore Amiga was a home computer sold from 1985 to the mid-1990s, and nearly all its
software came on 3.5-inch floppies. When a floppy is put in at start-up, the Amiga reads the first
1024 bytes, the *boot block*, and runs the program in it. A boot block virus is such a program. It
stays in memory when the user presses reset, and writes itself over the boot block of every
writable disk it gets to see. The SCA virus of 1987 is the best-known early one, and hundreds
followed.

More on the individual viruses: Virus Help Team Denmark, <https://www.vht-dk.dk/amiga/>.

## Releases

A tag `v1.2.3` builds, tests and publishes these files; if any step fails, there is no release.

| File | What it is | How it is built |
|---|---|---|
| `AmigaVirusScan-win-x64.exe` | the window program | `windows-latest`, `dotnet publish -c Release -r win-x64` |
| `amigavirusscan-cli-win-x64.exe` | the command-line program | the same |
| `SHA256SUMS.txt` | the checksum of both files | `Get-FileHash` |

```powershell
git tag v0.1.0
git push origin v0.1.0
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
- The descriptions of individual viruses that the database links to are by Virus Help Team
  Denmark, <https://www.vht-dk.dk/amiga/>.

## Licence

MIT for this project's own code, see [LICENSE](LICENSE). The three database files in
`src/AmigaVirusScan.Core/Database` are **not** covered by it: they belong to the authors of Amiga
Bootblock Reader, whose repository states no licence. If you pass this project on, or build on it,
that is for you to settle with them.
