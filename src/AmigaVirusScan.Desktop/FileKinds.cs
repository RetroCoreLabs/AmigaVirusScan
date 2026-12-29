//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// Picks the picture and colour of a file on an Amiga disk by its name, as a file browser does. The content is not read.
/// </summary>
internal static class FileKinds
{
    /// <summary>
    /// Gives the kind of a file.
    /// </summary>
    /// <param name="path">
    /// The path on the Amiga disk.
    /// </param>
    /// <returns>
    /// The kind; <see cref="ItemKind.OtherFile"/> when the name does not tell.
    /// </returns>
    public static ItemKind Of(string path)
    {
        string name = path.Substring(path.LastIndexOf('/') + 1).ToUpperInvariant();

        // Amiga music often has its kind in front: mod.title.
        if (name.StartsWith("MOD.", StringComparison.Ordinal) || name.StartsWith("MED.", StringComparison.Ordinal))
        {
            return ItemKind.SoundFile;
        }

        switch (Path.GetExtension(name))
        {
            case ".INFO" or ".IFF" or ".ILBM" or ".LBM" or ".PIC" or ".GIF" or ".JPG" or ".JPEG" or ".PNG" or ".BRUSH" or ".ANIM":
                return ItemKind.PictureFile;
            case ".TXT" or ".DOC" or ".DOCS" or ".GUIDE" or ".README" or ".ME" or ".REXX" or ".C" or ".H" or ".S" or ".ASM" or ".I" or ".BAS":
                return ItemKind.TextFile;
            case ".MOD" or ".MED" or ".8SVX" or ".SND" or ".SMUS" or ".WAV":
                return ItemKind.SoundFile;
            case ".LHA" or ".LZH" or ".LZX" or ".ZIP" or ".ZOO" or ".ARC" or ".DMS" or ".PP":
                return ItemKind.ArchiveFile;
            case ".LIBRARY" or ".DEVICE" or ".HANDLER" or ".RESOURCE" or ".DATATYPE" or ".GADGET" or ".EXE":
                return ItemKind.ProgramFile;
        }

        // The folder C holds the AmigaDOS commands.
        return path.StartsWith("/C/", StringComparison.OrdinalIgnoreCase) ? ItemKind.ProgramFile
            : name.StartsWith("README", StringComparison.Ordinal) || name.StartsWith("READ.ME", StringComparison.Ordinal)
                || name is "STARTUP-SEQUENCE" or "USER-STARTUP" or "SHELL-STARTUP" ? ItemKind.TextFile
            : ItemKind.OtherFile;
    }

    /// <summary>
    /// Gives the kind of a disk image.
    /// </summary>
    /// <param name="disk">
    /// The line of the disk in the list.
    /// </param>
    /// <returns>
    /// A hard disk, an archive or a floppy. Before the scan the name of the image decides.
    /// </returns>
    public static ItemKind Of(DiskRow disk)
        => disk.IsArchive || (disk.Disk == null && Path.GetExtension(disk.Path).ToUpperInvariant() is ".LHA" or ".LZH" or ".LZX") ? ItemKind.ArchiveFile
            : disk.IsHardDisk || (disk.Disk == null && string.Equals(Path.GetExtension(disk.Path), ".hdf", StringComparison.OrdinalIgnoreCase))
            ? ItemKind.HardDisk : ItemKind.FloppyDisk;
}
