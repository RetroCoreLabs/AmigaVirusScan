# amigavirusscan-cli

A command-line program that finds and removes boot block viruses in Amiga floppy disk images.

You need it when there are too many images to look at by hand, or when a script should check them.

- Check a whole folder of images and list only the infected ones.
- Repair infected images, or see first what a repair would do.
- Take the boot block out of one image and write it onto another.
- Get the results as JSON, and a yes or no as the exit code.

```powershell
# from the src folder; needs the .NET 11 SDK
dotnet publish AmigaVirusScan.Cli -c Release -r win-x64 -o publish -nodeReuse:false
.\publish\amigavirusscan-cli.exe scan "$HOME\Documents\Amiga" -r -p
```

Every command and option: [The command-line program](../docs/COMMAND-LINE.md).
Back to the [repository README](../../README.md).
