//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System.IO;
using AmigaVirusScan.Core;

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
    /// Boot blocks known by name as a virus.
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
    /// Commodore's standard boot block.
    /// </summary>
    Clean,

    /// <summary>
    /// No boot code, or code the ROM will not run.
    /// </summary>
    NotBootable,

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
    public DiskRow(string path, ScanResult result)
    {
        Path = path;
        Result = result;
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
    public ScanResult? Result { get; }

    /// <summary>
    /// Gets why the file could not be read; null when it was scanned or is still to be scanned.
    /// </summary>
    public string? Error { get; }

    /// <summary>
    /// Gets a value indicating whether the file was read by a scan, also when that failed.
    /// </summary>
    public bool IsScanned => Result != null || Error != null;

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
    public string VerdictWord => !IsScanned ? NotScannedWord : Result == null ? ScanReport.UnreadableWord : ScanReport.VerdictWord(Result.Verdict);

    /// <summary>
    /// Gets what was found: the name of the boot block, or why the file could not be read.
    /// </summary>
    public string Found => Result == null ? Error ?? string.Empty : Result.Title;

    /// <summary>
    /// Gets the disk type from the boot block, for example <c>DOS\0 (Old File System)</c>.
    /// </summary>
    public string DiskType => Result == null ? string.Empty : Result.DiskType;

    /// <summary>
    /// Gets "yes" when the Kickstart ROM would run the boot code, "no" when not.
    /// </summary>
    public string Boots => Result == null ? string.Empty : Result.Bootable ? "yes" : "no";

    /// <summary>
    /// Gets a value indicating whether the verdict is a good one (green dot): clean or known harmless.
    /// </summary>
    public bool IsGood => Result != null && Result.Verdict is ScanVerdict.Clean or ScanVerdict.KnownHarmless;

    /// <summary>
    /// Gets a value indicating whether the verdict needs a look (amber dot): suspicious boot code.
    /// </summary>
    public bool IsWarning => Result != null && Result.Verdict == ScanVerdict.Suspicious;

    /// <summary>
    /// Gets a value indicating whether the verdict is bad (red dot): a virus, or a file that could not be read.
    /// </summary>
    public bool IsFault => Error != null || Result != null && Result.Verdict == ScanVerdict.Virus;

    /// <summary>
    /// Gets a value indicating whether a repair is called for: a virus or suspicious boot code.
    /// </summary>
    public bool NeedsRepair => Result != null && Result.NeedsRepair;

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

            if (Result == null)
            {
                return DiskFilter.Unreadable;
            }

            return Result.Verdict switch
            {
                ScanVerdict.Virus => DiskFilter.Virus,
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

        if (Result == null)
        {
            return ScanReport.UnreadableWord + ": " + Error + "\n" + Path + "\n";
        }

        using StringWriter text = new StringWriter();
        ScanReport.WriteFull(text, Result);
        return text.ToString();
    }
}
