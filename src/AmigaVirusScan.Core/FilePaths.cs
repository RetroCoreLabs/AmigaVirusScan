//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;

namespace AmigaVirusScan.Core;

/// <summary>
/// Compares paths of this computer the way its file system does.
/// </summary>
/// <remarks>
/// On Linux <c>Games.adf</c> and <c>games.adf</c> are two files. On Windows and, as it comes, on a Mac they are one.
/// Names on an Amiga disk are another matter: there letter case never counts.
/// </remarks>
public static class FilePaths
{
    /// <summary>
    /// Gets how two paths are compared.
    /// </summary>
    public static StringComparison Comparison => OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

    /// <summary>
    /// Gets the same rule for a set or a dictionary with paths in it.
    /// </summary>
    public static StringComparer Comparer => OperatingSystem.IsLinux() ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;

    /// <summary>
    /// Tells whether a folder is another folder or inside it.
    /// </summary>
    /// <param name="folder">
    /// The folder.
    /// </param>
    /// <param name="outer">
    /// The folder it may be in.
    /// </param>
    /// <returns>
    /// True when it is.
    /// </returns>
    public static bool IsInside(string folder, string outer)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(outer);
        return folder.StartsWith(outer, Comparison)
            && (folder.Length == outer.Length || Path.EndsInDirectorySeparator(outer) || folder[outer.Length] == Path.DirectorySeparatorChar);
    }
}
