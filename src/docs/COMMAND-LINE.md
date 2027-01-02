# The command-line program

`amigavirusscan-cli.exe` (`amigavirusscan-cli` on Linux and the Mac) runs inside a terminal window or a script. It checks one disk image or whole
folders, removes viruses from boot blocks and files, and tells a script the result through its exit code. For looking
through disks by hand, the [window program](WINDOW-PROGRAM.md) is easier.

```text
amigavirusscan-cli scan <file or folder>... [-r] [-v] [-p] [--boot-only] [--json]
amigavirusscan-cli info <file>
amigavirusscan-cli repair <file or folder>... [--install auto|1x|2x | --clear | --from <file>]
                                              [--flags 0..7] [--delete-viruses] [--boot-only]
                                              [--no-backup] [--force] [--dry-run] [-r]
amigavirusscan-cli extract <file> <output file>
amigavirusscan-cli library [download | --viruses]
amigavirusscan-cli database [--viruses | --all]
amigavirusscan-cli version
amigavirusscan-cli help
```

## scan

Judges the boot block and the files of each image. Nothing is changed. Files are checked with the
Amiga virus library, which [`library download`](#library) gets once; without it only boot blocks are
checked.

| Option | What it does |
|---|---|
| `-r`, `--recursive` | also looks in sub-folders |
| `-v`, `--verbose` | shows checksum, disk type and code findings for every image |
| `-p`, `--problems-only` | prints only images with a virus, suspicious code or damage |
| `--boot-only` | checks boot blocks, not files |
| `--json` | prints the results as JSON |

A named file is scanned whatever its extension. In a folder, files ending in `.adf`, `.adz`,
`.afd`, `.adf.gz`, `.hdf`, `.dms`, `.lha`, `.lzh` and `.lzx` are scanned.

Every file in an LhA (`.lha`, `.lzh`) or LZX archive (`.lzx`) is checked. An archive or a floppy image that is itself a file, on a disk
or in another archive, is opened too, and the path says where the infected file is: `/Game/Disk.1/C/Dir` is the file
`C/Dir` on the floppy image `Disk.1` in the folder `Game`. An archive is only read: `repair` leaves it alone.

Packed floppies (`.dms`) are read like other floppies and never changed, and a file packed by PowerPacker, or after version 0.5.0 by Rob Northen's program, is
unpacked in memory and checked. A floppy can be split over two `.dms` files; then only the boot block in the first one is checked.

Some files on a damaged floppy can be read, but have blocks of another file in them. They are checked, and listed as
*Damaged*: a virus that lay in the lost part is not found. In the JSON output they are in `damaged`.

Two files in one folder can have the same name on a damaged or badly written disk. Both are checked. The second one is
shown with a number, `/Notes{882}`, the block on the disk where it starts.

A folder with five example images:

```text
> amigavirusscan-cli scan Amiga
SUSPICIOUS   Amiga\Club disk 14.adf
             Unknown boot code that behaves like a virus
  Why         : Not in the database, but the code both arranges to survive a reset and can change disks. Virus killers and some utility boot blocks do the same, so look at the findings before repairing.
  Code does   :
    at $00C  sets CoolCapture (ExecBase+$2E): code to run after a reset
    at $014  overwrites the address of exec DoIO (-454): all disk access then passes through this code
NOT BOOTABLE Amiga\Letters 1989.adf
             No boot code
UNKNOWN      Amiga\Space game.adf
             Unknown boot code
VIRUS        Amiga\Utilities 3.adf
             SCA Virus
  Read about  : SCA Virus: https://vht-dk.dk/amiga/desc/txt/sca.htm
  Why         : The database names this boot block as a virus (matched by a run of bytes found in the block).
  Database    : SCA Virus [Virus], KS1.3
CLEAN        Amiga\Workbench.adf
             Standard boot block (Kickstart 1.x)

5 image(s): 1 virus, 1 suspicious, 1 unknown boot code, 0 known harmless, 1 clean, 1 not bootable, 0 could not be read.
```

An infected file is listed under its disk, with its size and the virus:

```text
VIRUS        Amiga\Games 7.adf
             2 infected files (Butonic 3.00 and others). Boot block: Unknown boot code
  Files       : 57 files checked, 2 files have a virus
  INFECTED    : /\A0\A0\A0 (2,916 bytes): Butonic 3.00, the whole program is a virus or trojan
  INFECTED    : /l/Disk-Validator (1,848 bytes): Saddam 1, the whole program is a virus or trojan
  Read about  : Butonic 3.00: https://vht-dk.dk/amiga/desc/txt/butonic300.htm
  Read about  : Saddam 1: https://vht-dk.dk/amiga/desc/txt/diskvalidator.htm
```

`Read about` gives the page that describes the virus in the Amiga Virus Encyclopedia of Virus Help Team.
A virus without a known page of its own gets the encyclopedia's index. With `--json` the address is in
`readAbout`. The program itself does not go online for this; the list of addresses is built in.

The Saddam virus also scrambles other files on the disk, so that an Amiga without the virus cannot
read them. Those are listed with `Scrambled`. They are unscrambled in memory and checked like the rest;
the disk is not changed. With `--json` their names are in `scrambledBySaddam`.

A character that cannot be seen is written as a backslash and its code. The Butonic virus hides
behind a name of three such characters.

A hard disk gets `VIRUS`, `NO VIRUS` or `NOT CHECKED`, as it has no floppy boot block.

With `--json`, each image is one object in a list:

```json
{
  "file": "Workbench.adf",
  "verdict": "Clean",
  "title": "Standard boot block (Kickstart 1.x)",
  "explanation": "The boot code is Commodore\u0027s standard code, byte for byte, with nothing after it.",
  "needsRepair": false,
  "bootable": true,
  "diskType": "DOS\\0 (Old File System)",
  "imageBytes": 901120,
  "compressed": false,
  "checksumStored": "C0200F19",
  "checksumRight": "C0200F19",
  "checksumValid": true,
  "crc32": "7C9EFC5E",
  "codeFindings": [],
  "lamerDamagedBlocks": []
}
```

## info

Prints everything about one image, with a hex dump of its boot block.

## repair

Takes viruses out of the files on floppy and hard disk images, and replaces the boot block of a floppy when
it is a virus or suspicious. Files are repaired with the Amiga virus library, which
[`library download`](#library) gets once.

A file that is nothing but a virus can only be deleted. That is done only with `--delete-viruses`; without
it the file is named and stays, and the exit code is `1`.

| Option | What it does |
|---|---|
| `--install auto` | writes Commodore's standard boot block; the default. `auto` takes the 1.x code for an Old File System disk and the 2.x code for any other |
| `--install 1x`, `--install 2x` | the same, with the boot code you choose |
| `--clear` | writes a boot block with no code: the disk no longer boots |
| `--from <file>` | writes the boot block from a 1024-byte file, for example one made with `extract` |
| `--flags 0..7` | the file system flags to write; by default the disk keeps its own |
| `--delete-viruses` | deletes files that are nothing but a virus |
| `--boot-only` | repairs only the boot block, not files |
| `--no-backup` | does not save the old boot block |
| `--force` | also replaces boot blocks that are not a virus |
| `--dry-run` | says what would be done, changes nothing |
| `-r`, `--recursive` | also looks in sub-folders |

The old boot block is saved beside the image as `<name>.bootblock.bak`. When files are repaired, the whole
image as it was is always kept as `<name>.before-repair.bak`. An earlier backup is never
overwritten. Compressed and extended images are not changed.

What a repair changed is written in a log, the same one as the window's: the time, the image, what was done to each file and
the boot block, and where the old ones are kept. The last line of the output says where the log is. When the log
cannot be written, the repair is still done, the program says so and the exit code is `2`.

```text
> amigavirusscan-cli repair "Utilities 3.adf"
REPAIRED     Utilities 3.adf
             Was: SCA Virus
             Installed the standard Kickstart 1.x boot block (file system flags 0).
             Now: CLEAN: Standard boot block (Kickstart 1.x)
             Old boot block saved in Utilities 3.adf.bootblock.bak

1 image(s): 1 repaired, 0 left alone, 0 failed.
What was changed is written in the log: Logs\changes.log
```

A disk with two viruses in files:

```text
> amigavirusscan-cli repair "Weird Dreams.adf" --delete-viruses
REPAIRED     Weird Dreams.adf
             Was: 2 infected files (Butonic 3.00 and others). Boot block: Unknown boot code
             /\A0\A0\A0: the whole file is Butonic 3.00, deleted. Its line in s/startup-sequence is taken out.
             /l/Disk-Validator: the whole file is Saddam 1, deleted.
             Now: UNKNOWN: Unknown boot code
             The image as it was is saved in Weird Dreams.adf.before-repair.bak

1 image(s): 1 repaired, 0 left alone, 0 failed.
```

## extract

Saves the 1024-byte boot block of an image to a file.

## library

Says whether the Amiga virus library is there and how many viruses it knows. `library download` gets it
from aminet.net (103 KB) and keeps it unchanged in the program's data folder, by default
`%USERPROFILE%\AmigaVirusScan` (`~/AmigaVirusScan` on Linux and the Mac); the window program uses the same copy. `library --viruses` lists the
names it knows.

It is `xvs.library` by Georg Wittmann, Alex van Niel and Jan Erik Olausen, free for non-commercial
use: <https://aminet.net/package/util/virus/xvslibrary>.

## database

Says what the built-in list of known boot blocks holds. `--viruses` lists the names of the viruses,
`--all` every name.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | no virus and no suspicious boot code found, or everything found was repaired |
| `1` | a virus or suspicious boot code was found; after `repair`: infected files are still there |
| `2` | wrong command line, or a file could not be read or written |

A script that stops when a collection has an infected disk:

```powershell
.\amigavirusscan-cli.exe scan .\Disks -r -p
if ($LASTEXITCODE -eq 1) { throw "infected disk images found" }
```

## Settings as environment variables

| Setting | Option | Environment variable |
|---|---|---|
| Look in sub-folders | `-r`, `--recursive` | `AMIGAVIRUSSCAN_RECURSIVE=1` |
| Check boot blocks only | `--boot-only` | `AMIGAVIRUSSCAN_BOOT_ONLY=1` |
| Folder of the virus library | | `AMIGAVIRUSSCAN_VIRUS_LIBRARY` |
| Folder of the log of changes | | `AMIGAVIRUSSCAN_LOG_FOLDER` |
| Do not save the old boot block | `--no-backup` | `AMIGAVIRUSSCAN_NO_BACKUP=1` |

## What it does not do

It does not look inside files packed in another way than LhA, LZX, DMS, PowerPacker and (after version 0.5.0) Rob Northen's program, and changes none of them. It does not repair compressed images, and not every infected file can be
repaired. What a repair can and cannot bring back is in
[How detection and repair work](DETECTION-AND-REPAIR.md#what-a-repair-gives-back-and-what-it-cannot).
