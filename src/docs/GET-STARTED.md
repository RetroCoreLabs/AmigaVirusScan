# Get started

From nothing to the first cleaned disk image.

## 1. Get the programs

Download them from the [latest release](https://github.com/RetroCoreLabs/AmigaVirusScan/releases/latest):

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

Each program is one file, with nothing to install and nothing else to copy. `SHA256SUMS.txt` in the release has
the checksum of each download.

### Windows

The programs are not signed, so Windows may warn at the first start: choose *More info*, then *Run anyway*.

The guides call the programs `AmigaVirusScan.Desktop.exe` and `amigavirusscan.exe`. Rename the files to that,
or type the longer names.

Up to version 0.6.0 they were called `AmigaVirusScan.exe` and `amigavirusscan-cli.exe`. Change scripts and shortcuts
that use those names. Settings and the virus library stay where they are.

### Linux

```bash
tar -xzf AmigaVirusScan.Desktop-linux-x64.tar.gz
AmigaVirusScan.Desktop-linux-x64/AmigaVirusScan.Desktop  # start it from here,
AmigaVirusScan.Desktop-linux-x64/install.sh              # or put it in the application menu

tar -xzf amigavirusscan-linux-x64.tar.gz
amigavirusscan-linux-x64/amigavirusscan help
```

`install.sh` copies the program and its icon into your home folder; it needs no administrator rights.
`install.sh --uninstall` takes them away again.

### Mac

Unpack the `.zip` and drag *AmigaVirusScan* to *Applications*. The program is not registered with Apple, so the Mac
refuses to open it until you take off the mark it puts on every download:

```bash
xattr -dr com.apple.quarantine /Applications/AmigaVirusScan.app

tar -xzf amigavirusscan-osx-arm64.tar.gz     # osx-x64 on an Intel Mac
xattr -dr com.apple.quarantine amigavirusscan-osx-arm64
amigavirusscan-osx-arm64/amigavirusscan help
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
.\amigavirusscan.exe library download
```

Both programs use the same copy. Without it, only boot blocks are checked, and the programs say so.

## 3. Check your disks

**In a terminal:**

```powershell
.\amigavirusscan.exe scan "$HOME\Documents\Amiga" -r -p
```

`-r` looks in sub-folders too. `-p` prints only the disks with a problem, and a count of the rest.
Scanning never changes a file.

![A terminal: five example disks are scanned, and the one with the SCA virus is repaired.](images/readme/terminal.png)

**In the window:** start `AmigaVirusScan.Desktop.exe`, drop the folder on it, and press `Scan`.

![The window after scanning a folder with seven example disk images. Three need attention, two of them because of infected files.](images/readme/window-light.png)

## 4. Read the result

| Verdict | What to do |
|---|---|
| **Clean**, **Not bootable**, **Known** | Nothing. |
| **Unknown** | Usually a game's or demo's own loader. Leave it, unless you have a reason not to. |
| **Suspicious** | Read what the boot code does before you repair. Old virus killers also look like this. |
| **Virus** | Repair it: [the boot block](#5-clean-a-boot-block) or [the files](#6-clean-infected-files). |

## 5. Clean a boot block

**In a terminal**, first ask what would happen, then do it:

```powershell
.\amigavirusscan.exe repair "Utilities 3.adf" --dry-run
.\amigavirusscan.exe repair "Utilities 3.adf"
```

**In the window:** select the disk, press `Repair...` and choose *Install standard boot block*.

![The question before a repair: install the standard boot block, remove the boot code, or cancel.](images/readme/repair-question.png)

Only the first 1024 bytes of the image change. The old ones are saved beside it, as
`Utilities 3.adf.bootblock.bak`.

## 6. Clean infected files

**In the window:** select the disk and press `Repair...`. The question names every file and what happens to it.

![The question before infected files are repaired: one is deleted, two are repaired.](images/readme/repair-files-question.png)

A virus attached to a program is taken out. A file that is nothing but a virus can only be deleted;
*Repair, delete nothing* leaves it on the disk.

**In a terminal:**

```powershell
.\amigavirusscan.exe repair "Games 7.adf" --dry-run
.\amigavirusscan.exe repair "Games 7.adf" --delete-viruses
```

The whole image as it was is kept beside the new one, as `Games 7.adf.before-repair.bak`. To undo the repair,
delete the new image and give the old one its name back.

What was changed on which disk is written in a log. In the window `Ctrl+L` shows it; in a terminal the last line of a repair says
where the file is.

## 7. If a game no longer starts

Many games kept their own loader in the boot block. The virus wrote itself over that loader, so it
was already gone before the repair. Take the boot block from a clean copy of the same disk:

```powershell
.\amigavirusscan.exe extract "clean copy.adf" loader.bootblock
.\amigavirusscan.exe repair "my copy.adf" --from loader.bootblock --force
```

To undo a repair, put the backup back the same way. This brings the virus back too:

```powershell
.\amigavirusscan.exe repair "my copy.adf" --from "my copy.adf.bootblock.bak" --force
```

## Next

- [The window program](WINDOW-PROGRAM.md)
- [The command-line program](COMMAND-LINE.md)
- [How detection and repair work](DETECTION-AND-REPAIR.md)
