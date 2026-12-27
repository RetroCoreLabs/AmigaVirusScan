//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;

namespace AmigaVirusScan.Core;

/// <summary>
/// Finds the disk image files in a folder.
/// </summary>
/// <remarks>
/// A file the user names is always scanned, whatever it is called: the scanner decides what a file
/// is from its content. Only when a whole FOLDER is given does the name matter, so that a folder
/// of mixed files is not scanned file by file.
/// </remarks>
public static class ImageFiles
{
    /// <summary>
    /// The file name endings taken as disk images in a folder. <c>.afd</c> is a common misspelling
    /// of <c>.adf</c>; <c>.adz</c> and <c>.adf.gz</c> are gzip-compressed images; <c>.hdf</c> is a hard disk.
    /// </summary>
    private static readonly string[] s_endings = [".adf", ".adz", ".afd", ".adf.gz", ".hdf"];

    /// <summary>
    /// Tells whether a file name ends like a disk image.
    /// </summary>
    /// <param name="path">
    /// The file name or path.
    /// </param>
    /// <returns>
    /// True for <c>.adf</c>, <c>.adz</c>, <c>.afd</c>, <c>.adf.gz</c> and <c>.hdf</c>, in any letter case.
    /// </returns>
    public static bool HasImageEnding(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        for (int i = 0; i < s_endings.Length; i++)
        {
            if (path.EndsWith(s_endings[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Adds the image files of a folder to a list, sorted by name.
    /// </summary>
    /// <param name="folder">
    /// The folder to look in.
    /// </param>
    /// <param name="recursive">
    /// True to look in its sub-folders too.
    /// </param>
    /// <param name="files">
    /// The list the paths are added to.
    /// </param>
    public static void AddFromFolder(string folder, bool recursive, List<string> files)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(files);

        string[] inFolder = Directory.GetFiles(
            folder,
            "*",
            recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly);
        Array.Sort(inFolder, StringComparer.OrdinalIgnoreCase);
        for (int f = 0; f < inFolder.Length; f++)
        {
            if (HasImageEnding(inFolder[f]))
            {
                files.Add(inFolder[f]);
            }
        }
    }
}
