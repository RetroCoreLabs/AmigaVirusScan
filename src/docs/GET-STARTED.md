# Get started

From nothing to the first cleaned disk image.

## 1. Get the programs

Download them from the [latest release](https://github.com/RetroCoreLabs/AmigaVirusScan/releases/latest):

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

Each program is one file, with nothing to install and nothing else to copy. `SHA256SUMS.txt` in the release has
the checksum of each download. Version 0.1.0 has the Windows files only. The others can be
[built](#or-build-them-yourself), or taken from the newest green run on the
[build page](https://github.com/RetroCoreLabs/AmigaVirusScan/actions/workflows/build.yml) when you are signed in to
GitHub.

### Windows

The programs are not signed, so Windows may warn at the first start: choose *More info*, then *Run anyway*.

The guides call the programs `AmigaVirusScan.exe` and `amigavirusscan-cli.exe`. Rename the files to that,
or type the longer names.

### Linux

```bash
tar -xzf AmigaVirusScan-linux-x64.tar.gz
AmigaVirusScan-linux-x64/AmigaVirusScan          # start it from here,
AmigaVirusScan-linux-x64/install.sh              # or put it in the application menu

tar -xzf amigavirusscan-cli-linux-x64.tar.gz
amigavirusscan-cli-linux-x64/amigavirusscan-cli help
```

`install.sh` copies the program and its icon into your home folder; it needs no administrator rights.
`install.sh --uninstall` takes them away again.

### Mac

Unpack the `.zip` and drag *AmigaVirusScan* to *Applications*. The program is not registered with Apple, so the Mac
refuses to open it until you take off the mark it puts on every download:

```bash
xattr -dr com.apple.quarantine /Applications/AmigaVirusScan.app

tar -xzf amigavirusscan-cli-osx-arm64.tar.gz     # osx-x64 on an Intel Mac
xattr -dr com.apple.quarantine amigavirusscan-cli-osx-arm64
amigavirusscan-cli-osx-arm64/amigavirusscan-cli help
```

In the rest of this guide, leave out `.exe` and write `./` for `.\` on Linux and the Mac.

### Or build them yourself

You need the .NET 11 SDK. Check with `dotnet --version`.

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

On Linux and the Mac, use PowerShell 7 (`pwsh`) and write `/` in place of `\`.

The three other repositories hold parts that both programs use; the script packs them into a folder
where the build finds them.

`src/publish` now holds the two programs for the system you built on, each one file as in the release.

## 2. Get the virus library

The check of boot blocks is built in. To have the files on the disks checked too, the programs need
`xvs.library`, the virus library that Amiga virus killers use. It is downloaded once, 103 KB, from
Aminet.

**In the window:** answer *Download* when it asks at the first start.

**In a terminal:**

```powershell
.\amigavirusscan-cli.exe library download
```

Both programs use the same copy. Without it, only boot blocks are checked, and the programs say so.

## 3. Check your disks

**In a terminal:**

```powershell
.\amigavirusscan-cli.exe scan "$HOME\Documents\Amiga" -r -p
```

`-r` looks in sub-folders too. `-p` prints only the disks with a problem, and a count of the rest.
Scanning never changes a file.

![A terminal: five example disks are scanned, and the one with the SCA virus is repaired.](images/readme/terminal.png)

**In the window:** start `AmigaVirusScan.exe`, drop the folder on it, and press `Scan`.

![The window after scanning a folder with six example disk images. Two need repair and one has infected files.](images/readme/window-light.png)

## 4. Read the result

| Verdict | What to do |
|---|---|
| **Clean**, **Not bootable**, **Known** | Nothing. |
| **Unknown** | Usually a game's or demo's own loader. Leave it, unless you have a reason not to. |
| **Suspicious** | Read what the boot code does before you repair. Old virus killers also look like this. |
| **Virus** | In the boot block: repair it. In files: see below. |

**Infected files** are listed with their names. The programs do not repair them. Take the disk out of
use, or replace the files from a clean copy.

## 5. Clean a boot block

**In a terminal**, first ask what would happen, then do it:

```powershell
.\amigavirusscan-cli.exe repair "Utilities 3.adf" --dry-run
.\amigavirusscan-cli.exe repair "Utilities 3.adf"
```

**In the window:** select the disk, press `Repair...` and choose *Install standard boot block*.

![The question before a repair: install the standard boot block, remove the boot code, or cancel.](images/readme/repair-question.png)

Only the first 1024 bytes of the image change. The old ones are saved beside it, as
`Utilities 3.adf.bootblock.bak`.

## 6. If a game no longer starts

Many games kept their own loader in the boot block. The virus wrote itself over that loader, so it
was already gone before the repair. Take the boot block from a clean copy of the same disk:

```powershell
.\amigavirusscan-cli.exe extract "clean copy.adf" loader.bootblock
.\amigavirusscan-cli.exe repair "my copy.adf" --from loader.bootblock --force
```

To undo a repair, put the backup back the same way. This brings the virus back too:

```powershell
.\amigavirusscan-cli.exe repair "my copy.adf" --from "my copy.adf.bootblock.bak" --force
```

## Next

- [The window program](WINDOW-PROGRAM.md)
- [The command-line program](COMMAND-LINE.md)
- [How detection and repair work](DETECTION-AND-REPAIR.md)
