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
/// Finds the disk image and archive files in a folder.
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
    /// <c>.lha</c> and <c>.lzh</c> are archives. <c>.lzx</c> is an archive that cannot be opened: it is taken
    /// along so that the list says so, instead of leaving it out without a word.
    /// </summary>
    private static readonly string[] s_endings = [".adf", ".adz", ".afd", ".adf.gz", ".hdf", ".lha", ".lzh", ".lzx"];

    /// <summary>
    /// Tells whether a file name ends like a disk image or an archive.
    /// </summary>
    /// <param name="path">
    /// The file name or path.
    /// </param>
    /// <returns>
    /// True for <c>.adf</c>, <c>.adz</c>, <c>.afd</c>, <c>.adf.gz</c>, <c>.hdf</c>, <c>.lha</c>, <c>.lzh</c> and
    /// <c>.lzx</c>, in any letter case.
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
    /// <param name="notRead">
    /// Gets a line for each folder that could not be read, with the reason. The other folders are still searched:
    /// a folder without permission, or a network share that goes away, does not lose what was found.
    /// </param>
    public static void AddFromFolder(string folder, bool recursive, List<string> files, List<string> notRead)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(notRead);

        List<string> found = [];
        Stack<string> folders = new();
        folders.Push(folder);
        while (folders.TryPop(out string? next))
        {
            try
            {
                string[] inFolder = Directory.GetFiles(next);
                for (int f = 0; f < inFolder.Length; f++)
                {
                    if (HasImageEnding(inFolder[f]))
                    {
                        found.Add(inFolder[f]);
                    }
                }

                string[] below = recursive ? Directory.GetDirectories(next) : [];
                for (int i = 0; i < below.Length; i++)
                {
                    if (!LeadsBack(below[i]))
                    {
                        folders.Push(below[i]);
                    }
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                notRead.Add(next + ": " + error.Message);
            }
        }

        found.Sort(StringComparer.OrdinalIgnoreCase);
        files.AddRange(found);
    }

    // A link to a folder is followed, but not one to a folder it stands in itself: that would go round and round, and
    // list every image many times.
    private static bool LeadsBack(string folder)
    {
        DirectoryInfo link = new(folder);
        return link.LinkTarget != null
            && link.ResolveLinkTarget(returnFinalTarget: true) is { } target
            && FilePaths.IsInside(link.FullName, target.FullName);
    }
}
