# Get started

From nothing to the first cleaned disk image.

## 1. Get the programs

Finished programs are on the [Releases page](https://github.com/RetroCoreLabs/AmigaVirusScan/releases)
once a release has been published. Until then, build them; it takes one command for each.

You need the .NET 11 SDK. Check with `dotnet --version`.

```powershell
git clone https://github.com/RetroCoreLabs/AmigaVirusScan.git
cd AmigaVirusScan/src
dotnet publish AmigaVirusScan.Cli -c Release -r win-x64 -o publish -nodeReuse:false
```

The program is now `src/publish/amigavirusscan-cli.exe`, one file that runs on any 64-bit Windows
PC. Copy it wherever you like.

The window program is built the same way, with `AmigaVirusScan.Desktop` in place of
`AmigaVirusScan.Cli`. It needs the RetroFrame packages first; see
[CONTRIBUTING](../../.github/CONTRIBUTING.md#the-window-program-needs-retroframe).

## 2. Check your disks

**In a terminal:**

```powershell
.\amigavirusscan-cli.exe scan "$HOME\Documents\Amiga" -r -p
```

`-r` looks in sub-folders too. `-p` prints only the disks with a problem, and a count of the rest.
Scanning never changes a file.

**In the window:** start `AmigaVirusScan.exe` drop the folder on it, and press `Scan`.

![The window after scanning a folder with five example disk images. Two need repair.](images/readme/window-light.png)

## 3. Read the result

| Verdict | What to do |
|---|---|
| **Clean**, **Not bootable**, **Known** | Nothing. |
| **Unknown** | Usually a game's or demo's own loader. Leave it, unless you have a reason not to. |
| **Suspicious** | Read what the boot code does before you repair. Old virus killers also look like this. |
| **Virus** | Repair it. |

## 4. Clean a disk

**In a terminal**, first ask what would happen, then do it:

```powershell
.\amigavirusscan-cli.exe repair "Utilities 3.adf" --dry-run
.\amigavirusscan-cli.exe repair "Utilities 3.adf"
```

**In the window:** select the disk, press `Repair...` and choose *Install standard boot block*.

![The question before a repair: install the standard boot block, remove the boot code, or cancel.](images/readme/repair-question.png)

Only the first 1024 bytes of the image change. The old ones are saved beside it, as
`Utilities 3.adf.bootblock.bak`.

## 5. If a game no longer starts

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
