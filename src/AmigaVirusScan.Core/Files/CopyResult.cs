//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System.Collections.Generic;

namespace AmigaVirusScan.Core;

/// <summary>
/// What came of copying files to the PC.
/// </summary>
/// <param name="Files">
/// How many files were copied.
/// </param>
/// <param name="Bytes">
/// How many bytes they hold.
/// </param>
/// <param name="Scrambled">
/// How many of them the Saddam virus had scrambled; they were copied as they were before.
/// </param>
/// <param name="Renamed">
/// Those that got another name because Windows does not take the Amiga name.
/// </param>
/// <param name="LeftOut">
/// How many were left out because of an answer: the PC had one by that name, or there is a virus in it.
/// </param>
/// <param name="Problems">
/// Each file or folder that could not be copied, with the reason.
/// </param>
/// <param name="WasStopped">
/// True when it was stopped before the end.
/// </param>
public sealed record CopyResult(int Files, long Bytes, int Scrambled, IReadOnlyList<CopyItem> Renamed, int LeftOut, IReadOnlyList<string> Problems, bool WasStopped)
{
    /// <summary>
    /// Each file that was copied although the disk is damaged there, with what is wrong with it.
    /// </summary>
    public IReadOnlyList<string> Damaged { get; init; } = [];
}
