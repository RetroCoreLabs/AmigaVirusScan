//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

namespace AmigaVirusScan.Core;

/// <summary>
/// How the check of one file on a disk ended.
/// </summary>
public enum ScannedFileState
{
    /// <summary>
    /// Checked, and no virus was found.
    /// </summary>
    NoVirus,

    /// <summary>
    /// Checked, and no virus was found, but the file is packed: a virus inside it is not found.
    /// </summary>
    Packed,

    /// <summary>
    /// It has a virus.
    /// </summary>
    Infected,

    /// <summary>
    /// It could not be checked.
    /// </summary>
    NotChecked,

    /// <summary>
    /// It is a disk image, and its boot block is not known and behaves like a virus.
    /// </summary>
    Suspicious,
}

/// <summary>
/// One file that was met on a disk, whatever was found in it.
/// </summary>
/// <param name="Path">
/// Where it is on the Amiga disk, for example <c>/DH0/C/Dir</c>.
/// </param>
/// <param name="Size">
/// Its size in bytes, as the disk gives it; zero for a folder.
/// </param>
/// <param name="State">
/// How the check ended.
/// </param>
/// <param name="Detail">
/// The name of the virus, or why the file could not be checked; empty otherwise.
/// </param>
public sealed record ScannedFile(string Path, long Size, ScannedFileState State, string Detail)
{
    /// <summary>
    /// <see langword="true"/> for a folder or partition that could not be read, so that its files are not known.
    /// </summary>
    public bool IsFolder { get; init; }

    /// <summary>
    /// <see langword="true"/> when the Saddam virus had scrambled the file. It was unscrambled in memory and
    /// then checked; on the disk it is still scrambled.
    /// </summary>
    public bool IsScrambled { get; init; }

    /// <summary>
    /// What is wrong with the contents, when the disk is damaged at this file. It was checked as it is, but it is not
    /// the file it once was. Empty when nothing wrong is known.
    /// </summary>
    public string Damage { get; init; } = string.Empty;

    /// <summary>
    /// <see langword="true"/> for a file packed by PowerPacker or by Rob Northen's program. It was unpacked in memory, and what came out was checked.
    /// </summary>
    public bool IsUnpacked { get; init; }

    /// <summary>
    /// <see langword="true"/> for an archive or a disk image that was opened. The files in it follow, with
    /// its path in front of theirs.
    /// </summary>
    public bool IsOpened { get; init; }

    /// <summary>
    /// <see langword="true"/> for a file inside an archive or a disk image that is itself a file on the disk.
    /// </summary>
    public bool IsInside { get; init; }
}
