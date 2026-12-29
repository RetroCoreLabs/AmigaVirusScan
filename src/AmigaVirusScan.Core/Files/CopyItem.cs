//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;

namespace AmigaVirusScan.Core;

/// <summary>
/// A file or folder that is going to be copied to the PC.
/// </summary>
/// <param name="Source">
/// The file or folder on the Amiga disk.
/// </param>
/// <param name="Target">
/// The full path on the PC.
/// </param>
public sealed record CopyItem(DiskItem Source, string Target)
{
    /// <summary>
    /// Gets a value indicating whether the PC has a file by that name already.
    /// </summary>
    public bool Exists { get; init; }

    /// <summary>
    /// Gets the virus the last scan found in the file; null when it found none or the disk is not scanned.
    /// </summary>
    public string? Virus { get; init; }

    /// <summary>
    /// Gets a value indicating whether the name on the PC differs from the one on the Amiga disk.
    /// </summary>
    public bool IsRenamed => !string.Equals(System.IO.Path.GetFileName(Target), Source.Name, StringComparison.Ordinal);
}
