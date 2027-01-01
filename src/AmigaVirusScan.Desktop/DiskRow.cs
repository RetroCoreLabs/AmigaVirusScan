//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using AmigaVirusScan.Core;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The groups the side panel can show: all disks, or the disks with one verdict.
/// </summary>
internal enum DiskFilter
{
    /// <summary>
    /// Every disk in the list.
    /// </summary>
    All,

    /// <summary>
    /// Added to the list, but not scanned yet.
    /// </summary>
    NotScanned,

    /// <summary>
    /// A virus known by name, in the boot block or in a file.
    /// </summary>
    Virus,

    /// <summary>
    /// Unknown boot code that behaves like a virus.
    /// </summary>
    Suspicious,

    /// <summary>
    /// Unknown boot code that does not behave like a virus.
    /// </summary>
    Unknown,

    /// <summary>
    /// Boot blocks known by name that are not viruses.
    /// </summary>
    Known,

    /// <summary>
    /// Floppies with Commodore's standard boot block, and hard disks and archives without a known virus.
    /// </summary>
    Clean,

    /// <summary>
    /// No boot code, or code the ROM will not run.
    /// </summary>
    NotBootable,

    /// <summary>
    /// Hard disks and archives whose files could not be checked, because the virus library is not there or the partitions
    /// cannot be read.
    /// </summary>
    NotChecked,

    /// <summary>
    /// Files that could not be read as a disk image.
    /// </summary>
    Unreadable,
}

/// <summary>
/// One line of the disk list: an image file and what the scanner said about it, once it was scanned.
/// </summary>
/// <remarks>
/// A file that was only added has neither a result nor an error. A row never changes. After a scan or a repair the row is replaced by a new one, so the list
/// always shows one consistent result per file.
/// </remarks>
internal sealed class DiskRow
{
    /// <summary>
    /// The word shown in place of a verdict until the disk is scanned.
    /// </summary>
    internal const string NotScannedWord = "NOT SCANNED";

    /// <summary>
    /// Initializes a new instance of the <see cref="DiskRow"/> class for a file that was added and not scanned yet.
    /// </summary>
    /// <param name="path">
    /// The full path of the file.
    /// </param>
    public DiskRow(string path)
    {
        Path = path;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DiskRow"/> class for an image that was scanned.
    /// </summary>
    /// <param name="path">
    /// The full path of the image file.
    /// </param>
    /// <param name="result">
    /// What the scanner found.
    /// </param>
    public DiskRow(string path, DiskScanResult result)
    {
        Path = path;
        Disk = result;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DiskRow"/> class for a file that could not be read.
    /// </summary>
    /// <param name="path">
    /// The full path of the file.
    /// </param>
    /// <param name="error">
    /// Why it could not be read.
    /// </param>
    public DiskRow(string path, string error)
    {
        Path = path;
        Error = error;
    }

    /// <summary>
    /// Gets the full path of the image file.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// Gets what the scanner found; null when the file is not scanned yet or could not be read.
    /// </summary>
    public DiskScanResult? Disk { get; }

    /// <summary>
    /// Gets what the scanner found in the boot block; null for a hard disk and an archive too, which have none.
    /// </summary>
    public ScanResult? Result => Disk?.Boot;

    /// <summary>
    /// Gets a value indicating whether the image is a hard disk.
    /// </summary>
    public bool IsHardDisk => Disk is { IsHardDisk: true };

    /// <summary>
    /// Gets a value indicating whether it is an archive. An archive is only read, never changed.
    /// </summary>
    public bool IsArchive => Disk is { IsArchive: true };

    /// <summary>
    /// Gets whether it is a floppy, a hard disk or an archive, for its picture and colour.
    /// </summary>
    public ItemKind Kind => FileKinds.Of(this);

    /// <summary>
    /// Gets the infected files, shown under the row when it is selected.
    /// </summary>
    public IReadOnlyList<InfectedFile> InfectedFiles => Disk?.Files?.Infected ?? Array.Empty<InfectedFile>();

    /// <summary>
    /// Gets a value indicating whether there are infected files on the disk.
    /// </summary>
    public bool HasInfectedFiles => InfectedFiles.Count > 0;

    /// <summary>
    /// Gets how many files were checked and how many of them have a virus, for the list's Files column.
    /// </summary>
    public string FilesText => Disk?.Files == null ? string.Empty
        : Disk.Files.FilesChecked.ToString("N0", System.Globalization.CultureInfo.InvariantCulture)
            + (HasInfectedFiles ? ", " + InfectedFiles.Count.ToString("N0", System.Globalization.CultureInfo.InvariantCulture) + " infected" : string.Empty);

    /// <summary>
    /// Gets why the file could not be read; null when it was scanned or is still to be scanned.
    /// </summary>
    public string? Error { get; }

    /// <summary>
    /// Gets a value indicating whether the file was read by a scan, also when that failed.
    /// </summary>
    public bool IsScanned => Disk != null || Error != null;

    /// <summary>
    /// Gets the file name without its folder.
    /// </summary>
    public string FileName => System.IO.Path.GetFileName(Path);

    /// <summary>
    /// Gets the folder the file is in.
    /// </summary>
    public string Folder => System.IO.Path.GetDirectoryName(Path) ?? string.Empty;

    /// <summary>
    /// Gets the verdict word, the same one the command-line program prints.
    /// </summary>
    public string VerdictWord => !IsScanned ? NotScannedWord : Disk == null ? ScanReport.UnreadableWord : DiskReport.VerdictWord(Disk);

    /// <summary>
    /// Gets what was found: the name of the boot block, or why the file could not be read.
    /// </summary>
    public string Found => Disk == null ? Error ?? string.Empty : DiskReport.Title(Disk);

    /// <summary>
    /// Gets the disk type from the boot block, for example <c>DOS\0 (Old File System)</c>.
    /// </summary>
    public string DiskType => Result != null ? Result.DiskType : IsHardDisk ? "Hard disk" : IsArchive ? Disk!.ArchiveType + " archive" : string.Empty;

    /// <summary>
    /// Gets "yes" when the Kickstart ROM would run the boot code, "no" when not.
    /// </summary>
    public string Boots => Result == null ? string.Empty : Result.Bootable ? "yes" : "no";

    /// <summary>
    /// Gets a value indicating whether the verdict is a good one (green dot): clean or known harmless, and no file is scrambled.
    /// </summary>
    public bool IsGood => Group is DiskFilter.Clean or DiskFilter.Known && !HasScrambledFiles;

    /// <summary>
    /// Gets a value indicating whether the disk needs a look (amber dot): suspicious boot code, files that could not be checked,
    /// or files that the Saddam virus scrambled.
    /// </summary>
    public bool IsWarning => Group is DiskFilter.Suspicious or DiskFilter.NotChecked || (HasScrambledFiles && !IsFault);

    /// <summary>
    /// Gets a value indicating whether the verdict is bad (red dot): a virus, or a file that could not be read.
    /// </summary>
    public bool IsFault => Group is DiskFilter.Unreadable or DiskFilter.Virus;

    /// <summary>
    /// Gets a value indicating whether the boot block should be repaired: a virus or suspicious boot code in it.
    /// </summary>
    public bool NeedsBootRepair => Disk is { NeedsBootRepair: true };

    /// <summary>
    /// Gets a value indicating whether files should be repaired: they are infected, or the Saddam virus scrambled them.
    /// </summary>
    public bool NeedsFileRepair => Disk is { NeedsFileRepair: true };

    // Also those in an archive, which are not repaired but are not fine either.
    private bool HasScrambledFiles => Disk?.Files?.Scrambled > 0;

    /// <summary>
    /// Gets a value indicating whether the boot block or a file should be repaired.
    /// </summary>
    public bool NeedsRepair => NeedsBootRepair || NeedsFileRepair;

    /// <summary>
    /// Gets the side-panel group the row belongs to.
    /// </summary>
    public DiskFilter Group
    {
        get
        {
            if (!IsScanned)
            {
                return DiskFilter.NotScanned;
            }

            if (Disk == null)
            {
                return DiskFilter.Unreadable;
            }

            if (Disk.Verdict == DiskVerdict.Virus)
            {
                return DiskFilter.Virus;
            }

            if (Disk.Verdict == DiskVerdict.Suspicious)
            {
                return DiskFilter.Suspicious;
            }

            if (Result == null)
            {
                return Disk.Verdict == DiskVerdict.NotChecked ? DiskFilter.NotChecked : DiskFilter.Clean;
            }

            return Result.Verdict switch
            {
                ScanVerdict.Suspicious => DiskFilter.Suspicious,
                ScanVerdict.Unknown => DiskFilter.Unknown,
                ScanVerdict.KnownHarmless => DiskFilter.Known,
                ScanVerdict.Clean => DiskFilter.Clean,
                _ => DiskFilter.NotBootable,
            };
        }
    }

    /// <summary>
    /// Builds the full text about the disk: verdict, reasons, findings and the hex dump.
    /// </summary>
    /// <returns>
    /// The text shown in the detail pane.
    /// </returns>
    public string Report()
    {
        if (!IsScanned)
        {
            return NotScannedWord + ": press Scan to check this disk\n" + Path + "\n";
        }

        if (Disk == null)
        {
            return ScanReport.UnreadableWord + ": " + Error + "\n" + Path + "\n";
        }

        using StringWriter text = new StringWriter();
        DiskReport.WriteFull(text, Disk);
        return text.ToString();
    }
}
