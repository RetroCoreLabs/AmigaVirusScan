//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

namespace AmigaVirusScan.Core;

/// <summary>
/// The content of a file on an Amiga disk.
/// </summary>
/// <param name="Bytes">
/// The bytes of the file.
/// </param>
/// <param name="WasScrambled">
/// True when the Saddam virus had scrambled the file; <paramref name="Bytes"/> is what it was before.
/// </param>
public sealed record DiskContent(byte[] Bytes, bool WasScrambled)
{
    /// <summary>
    /// What is wrong with the contents, when the disk is damaged at this file; empty when nothing wrong is known.
    /// </summary>
    public string Damage { get; init; } = string.Empty;
}
