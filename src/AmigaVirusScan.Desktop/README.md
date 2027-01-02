# AmigaVirusScan

A window program that finds viruses in Amiga floppy and hard disk images, and removes them
from boot blocks and files.

You need it when you want to see what is on your disks: which are infected, what is in a boot block,
and what a repair would do before it is done.

- Drop images or a folder on the window, press Scan, and see one verdict for each disk.
- See which files on a disk are infected, once the Amiga virus library is downloaded.
- Open a disk in a tab, look at its files as text or hex, and copy them to the PC.
- Read why a disk got its verdict, with a hex dump of the boot block.
- Repair one disk, or all infected ones at once.
- Rename, delete and unscramble files on a disk.
- See in the log what was changed on which disk, and when.

The window with six example images:

![The window: a list of disk images with their verdicts, and a report on the selected one.](../docs/images/readme/window-light.png)

```powershell
# from the src folder; needs the .NET 11 SDK and the packages named below
dotnet publish AmigaVirusScan.Desktop -c Release -r win-x64 -o publish -nodeReuse:false
.\publish\AmigaVirusScan.Desktop.exe
```

How to get the packages: [CONTRIBUTING](../../.github/CONTRIBUTING.md#packages-from-three-other-repositories).
Every menu, key and setting: [The window program](../docs/WINDOW-PROGRAM.md).
Back to the [repository README](../../README.md).
