//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using RetroIO.Storage.Core;

namespace AmigaVirusScan.Core;

/// <summary>
/// Finds entries of a folder that cannot be opened because another entry has the same name.
/// </summary>
/// <remarks>
/// A file is opened by its name, and capitals make no difference on an Amiga. A folder of a damaged or badly made
/// disk can list <c>Notes</c> and <c>notes</c>; both names then open the same file, on an Amiga and here. Without
/// this check the content of one file would be taken for the other. A real disk with this was met: 1 of 1296 floppies.
/// </remarks>
internal static class DoubleNames
{
    /// <summary>
    /// What is said about such an entry.
    /// </summary>
    internal const string Reason = "it cannot be opened, also not on an Amiga: another file in this folder has the same name";

    /// <summary>
    /// Finds the entries.
    /// </summary>
    /// <param name="disk">
    /// The disk.
    /// </param>
    /// <param name="folder">
    /// The path of the folder.
    /// </param>
    /// <param name="entries">
    /// What the folder lists.
    /// </param>
    /// <returns>
    /// The numbers of the entries that cannot be opened; null when there are none, as nearly always.
    /// </returns>
    internal static HashSet<int>? Find(IFileSystemDriver disk, string folder, DirectoryEntry[] entries)
    {
        Dictionary<string, List<int>>? doubles = null;
        Dictionary<string, int> first = new(entries.Length, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < entries.Length; i++)
        {
            if (first.TryAdd(entries[i].Name, i))
            {
                continue;
            }

            doubles ??= new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
            if (!doubles.TryGetValue(entries[i].Name, out List<int>? same))
            {
                same = [first[entries[i].Name]];
                doubles.Add(entries[i].Name, same);
            }

            same.Add(i);
        }

        if (doubles is null)
        {
            return null;
        }

        // Ask the disk which entry each name leads to; an entry that is not the answer to its own name cannot be opened.
        HashSet<int> hidden = [];
        List<List<int>> groups = [.. doubles.Values];
        for (int g = 0; g < groups.Count; g++)
        {
            HashSet<string> answered = new(StringComparer.Ordinal);
            for (int i = 0; i < groups[g].Count; i++)
            {
                int number = groups[g][i];
                string name = entries[number].Name;
                FileMetadata listed = entries[number].Metadata;
                FileMetadata? opened = disk.GetMetadata(folder == "/" ? "/" + name : folder + "/" + name);
                bool isIt = opened is not null
                    && string.Equals(opened.Name, name, StringComparison.Ordinal)
                    && opened.Size == listed.Size
                    && opened.ModifiedTime == listed.ModifiedTime;
                if (!isIt || !answered.Add(name))
                {
                    hidden.Add(number);
                }
            }
        }

        return hidden.Count == 0 ? null : hidden;
    }
}
