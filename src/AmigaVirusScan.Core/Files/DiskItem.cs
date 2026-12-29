//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;

namespace AmigaVirusScan.Core;

/// <summary>
/// A file or folder on an Amiga disk, as its folder lists it.
/// </summary>
/// <param name="Path">
/// The path on the Amiga disk, starting with <c>/</c>. On a hard disk with partitions it starts with the partition.
/// </param>
/// <param name="Name">
/// The name.
/// </param>
/// <param name="IsFolder">
/// True for a folder, and for a partition of a hard disk.
/// </param>
/// <param name="Size">
/// The size in bytes; 0 for a folder.
/// </param>
/// <param name="Changed">
/// When it was last changed, by the clock of the Amiga; null when the disk does not say.
/// </param>
public sealed record DiskItem(string Path, string Name, bool IsFolder, long Size, DateTime? Changed)
{
    /// <summary>
    /// Gets the protection letters, <c>hsparwed</c>, with a <c>-</c> for each one that is off; empty when there are none.
    /// </summary>
    public string Protection { get; init; } = string.Empty;

    /// <summary>
    /// Gets the comment, the note an Amiga user can put on a file; empty when there is none.
    /// </summary>
    public string Comment { get; init; } = string.Empty;

    /// <summary>
    /// Gets a value indicating whether it is a link: another name for a file or folder that is somewhere else on the disk.
    /// </summary>
    public bool IsLink { get; init; }

    /// <summary>
    /// Gets why it cannot be opened, such as a partition with a file system that is not known; null when it can.
    /// </summary>
    public string? WhyNot { get; init; }
}
