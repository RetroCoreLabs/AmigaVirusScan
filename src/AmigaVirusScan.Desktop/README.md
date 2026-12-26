# AmigaVirusScan

A window program that finds and removes boot block viruses in Amiga floppy disk images.

You need it when you want to see what is on your disks: which are infected, what is in a boot block,
and what a repair would do before it is done.

- Drop images or a folder on the window, press Scan, and see one verdict for each disk.
- Read why a disk got its verdict, with a hex dump of the boot block.
- Repair one disk, or all infected ones at once.

The window with five example images:

![The window: a list of disk images with their verdicts, and a report on the selected one.](../docs/images/readme/window-light.png)

```powershell
# from the src folder; needs the .NET 11 SDK and the RetroFrame packages
dotnet publish AmigaVirusScan.Desktop -c Release -r win-x64 -o publish -nodeReuse:false
.\publish\AmigaVirusScan.exe
```

How to get the RetroFrame packages: [CONTRIBUTING](../../.github/CONTRIBUTING.md#the-window-program-needs-retroframe).
Every menu, key and setting: [The window program](../docs/WINDOW-PROGRAM.md).
Back to the [repository README](../../README.md).
