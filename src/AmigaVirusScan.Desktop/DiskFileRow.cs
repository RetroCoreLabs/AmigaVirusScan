//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System.Globalization;
using AmigaVirusScan.Core;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// A line in the file list of a disk tab.
/// </summary>
internal sealed class DiskFileRow
{
    /// <summary>
    /// Initializes a new instance of the <see cref="DiskFileRow"/> class.
    /// </summary>
    /// <param name="item">
    /// The file or folder.
    /// </param>
    /// <param name="scanned">
    /// What the scan found in the file; null when it was not scanned, and for a folder.
    /// </param>
    /// <param name="infectedInside">
    /// How many infected files are in it and below: in a folder, or in an archive or disk image that was opened.
    /// </param>
    public DiskFileRow(DiskItem item, ScannedFile? scanned, int infectedInside)
    {
        Item = item;
        Scanned = scanned;
        IsInfected = scanned?.State == ScannedFileState.Infected || infectedInside > 0;
        IsWarning = item.WhyNot != null || scanned?.State is ScannedFileState.NotChecked or ScannedFileState.Suspicious || ((scanned is { IsScrambled: true } or { Damage.Length: > 0 }) && !IsInfected);
        Scan = item.WhyNot != null ? "Cannot be opened: " + item.WhyNot
            : infectedInside > 0 && scanned?.State != ScannedFileState.Infected ? infectedInside.ToString("N0", CultureInfo.InvariantCulture) + (infectedInside == 1 ? " infected file" : " infected files")
            : scanned == null ? string.Empty
            : scanned.State switch
            {
                ScannedFileState.Infected => scanned.Detail,
                ScannedFileState.Packed => "Packed; not looked into",
                ScannedFileState.Suspicious => "Suspicious boot block: " + scanned.Detail,
                ScannedFileState.NoVirus when scanned.IsOpened => "No virus, also not in the files inside",
                ScannedFileState.NotChecked => "Not checked: " + DiskReport.Visible(scanned.Detail),
                _ => "No virus",
            }
            + (scanned.Damage.Length > 0 ? ", but the file is damaged" : string.Empty)
            + (scanned.IsScrambled ? ", scrambled by the Saddam virus" : string.Empty);
    }

    /// <summary>
    /// Gets the file or folder.
    /// </summary>
    public DiskItem Item { get; }

    /// <summary>
    /// Gets what the scan found in the file; null when it was not scanned, and for a folder.
    /// </summary>
    public ScannedFile? Scanned { get; }

    /// <summary>
    /// Gets what kind of thing it is, for its picture and colour.
    /// </summary>
    public ItemKind Kind => Item.IsFolder ? ItemKind.UserFolder : FileKinds.Of(Item.Path);

    /// <summary>
    /// Gets the name, with characters nobody can see written out.
    /// </summary>
    public string Name => DiskReport.Visible(Item.Name);

    /// <summary>
    /// Gets the size as shown; empty for a folder.
    /// </summary>
    public string SizeText => Item.IsFolder ? string.Empty : Item.Size.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>
    /// Gets the date and time as shown; empty when the disk does not say.
    /// </summary>
    public string ChangedText => Item.Changed?.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? string.Empty;

    /// <summary>
    /// Gets the protection letters.
    /// </summary>
    public string Protection => Item.Protection;

    /// <summary>
    /// Gets the comment, with characters nobody can see written out.
    /// </summary>
    public string Comment => (Item.IsLink ? "Link. " : string.Empty) + DiskReport.Visible(Item.Comment);

    /// <summary>
    /// Gets what the scan found, in words; empty when the disk was not scanned.
    /// </summary>
    public string Scan { get; }

    /// <summary>
    /// Gets a value indicating whether there is something to say in the Scan column.
    /// </summary>
    public bool HasScan => Scan.Length > 0;

    /// <summary>
    /// Gets a value indicating whether the file was checked and nothing is wrong with it: no virus, and not scrambled by one.
    /// </summary>
    public bool IsGood => Scanned?.State == ScannedFileState.NoVirus && !IsInfected && !IsWarning;

    /// <summary>
    /// Gets a value indicating whether there is a virus in the file, or in a file inside the folder.
    /// </summary>
    public bool IsInfected { get; }

    /// <summary>
    /// Gets a value indicating whether it cannot be opened, was not checked, or has no virus but was scrambled by the Saddam virus.
    /// </summary>
    public bool IsWarning { get; }
}
