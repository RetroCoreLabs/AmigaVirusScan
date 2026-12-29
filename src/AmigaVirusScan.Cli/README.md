# amigavirusscan-cli

A command-line program that finds viruses in Amiga floppy and hard disk images, and removes them
from boot blocks and files.

You need it when there are too many images to look at by hand, or when a script should check them.

- Check a whole folder of images and list only the infected ones.
- Repair infected images, or see first what a repair would do.
- Check every file on the disks too, once the Amiga virus library is downloaded (`library download`).
- Take the boot block out of one image and write it onto another.
- See in a log what was repaired on which disk, and when.
- Get the results as JSON, and a yes or no as the exit code.

```powershell
# from the src folder; needs the .NET 11 SDK and the packages named below
dotnet publish AmigaVirusScan.Cli -c Release -r win-x64 -o publish -nodeReuse:false
.\publish\amigavirusscan-cli.exe scan "$HOME\Documents\Amiga" -r -p
```

How to get the packages: [CONTRIBUTING](../../.github/CONTRIBUTING.md#packages-from-three-other-repositories).
Every command and option: [The command-line program](../docs/COMMAND-LINE.md).
Back to the [repository README](../../README.md).
