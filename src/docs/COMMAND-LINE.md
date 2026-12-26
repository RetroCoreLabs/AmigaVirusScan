# The command-line program

`amigavirusscan-cli.exe` runs inside a terminal window or a script. It checks one disk image or whole
folders, repairs infected ones, and tells a script the result through its exit code. For looking
through disks by hand, the [window program](WINDOW-PROGRAM.md) is easier.

```text
amigavirusscan-cli scan <file or folder>... [-r] [-v] [-p] [--json]
amigavirusscan-cli info <file>
amigavirusscan-cli repair <file or folder>... [--install auto|1x|2x | --clear | --from <file>]
                                              [--flags 0..7] [--no-backup] [--force] [--dry-run] [-r]
amigavirusscan-cli extract <file> <output file>
amigavirusscan-cli database [--viruses | --all]
amigavirusscan-cli version
amigavirusscan-cli help
```

## scan

Judges the boot block of each image. Nothing is changed.

| Option | What it does |
|---|---|
| `-r`, `--recursive` | also looks in sub-folders |
| `-v`, `--verbose` | shows checksum, disk type and code findings for every image |
| `-p`, `--problems-only` | prints only images with a virus, suspicious code or damage |
| `--json` | prints the results as JSON |

A named file is scanned whatever its extension. In a folder, files ending in `.adf`, `.adz`,
`.afd` and `.adf.gz` are scanned.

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
  Why         : The database names this boot block as a virus (matched by a run of bytes found in the block).
  Database    : SCA Virus [Virus], KS1.3
CLEAN        Amiga\Workbench.adf
             Standard boot block (Kickstart 1.x)

5 image(s): 1 virus, 1 suspicious, 1 unknown boot code, 0 known harmless, 1 clean, 1 not bootable, 0 could not be read.
```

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

Replaces the boot block of images with the verdict *Virus* or *Suspicious*.

| Option | What it does |
|---|---|
| `--install auto` | writes Commodore's standard boot block; the default. `auto` takes the 1.x code for an Old File System disk and the 2.x code for any other |
| `--install 1x`, `--install 2x` | the same, with the boot code you choose |
| `--clear` | writes a boot block with no code: the disk no longer boots |
| `--from <file>` | writes the boot block from a 1024-byte file, for example one made with `extract` |
| `--flags 0..7` | the file system flags to write; by default the disk keeps its own |
| `--no-backup` | does not save the old boot block |
| `--force` | also replaces boot blocks that are not a virus |
| `--dry-run` | says what would be done, changes nothing |
| `-r`, `--recursive` | also looks in sub-folders |

The old boot block is saved beside the image as `<name>.bootblock.bak`. An earlier backup is never
overwritten. Compressed images are left alone.

```text
> amigavirusscan-cli repair "Utilities 3.adf"
REPAIRED     Utilities 3.adf
             Was: SCA Virus
             Installed the standard Kickstart 1.x boot block (file system flags 0).
             Now: CLEAN: Standard boot block (Kickstart 1.x)
             Old boot block saved in Utilities 3.adf.bootblock.bak

1 image(s): 1 repaired, 0 left alone, 0 failed.
```

## extract

Saves the 1024-byte boot block of an image to a file.

## database

Says what the built-in list of known boot blocks holds. `--viruses` lists the names of the viruses,
`--all` every name.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | no virus and no suspicious boot code found, or everything found was repaired |
| `1` | a virus or suspicious boot code was found |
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
| Do not save the old boot block | `--no-backup` | `AMIGAVIRUSSCAN_NO_BACKUP=1` |

## What it does not do

It looks at boot blocks only, not at viruses inside program files. It does not repair compressed
images. What a repair can and cannot bring back is in
[How detection and repair work](DETECTION-AND-REPAIR.md#what-a-repair-gives-back-and-what-it-cannot).
