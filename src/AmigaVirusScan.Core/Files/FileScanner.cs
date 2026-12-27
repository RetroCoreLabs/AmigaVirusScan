//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using RetroIO.Storage.Core;

namespace AmigaVirusScan.Core;

/// <summary>
/// One infected file on a disk.
/// </summary>
/// <param name="Path">
/// Where it is on the Amiga disk, for example <c>/DH0/C/Dir</c>.
/// </param>
/// <param name="Size">
/// Its size in bytes.
/// </param>
/// <param name="Check">
/// What it is infected with.
/// </param>
public readonly record struct InfectedFile(string Path, long Size, FileCheck Check)
{
    /// <summary>
    /// The path with its invisible characters written out, for showing to a person.
    /// </summary>
    public string ShownPath => DiskReport.Visible(Path);
}

/// <summary>
/// What was found in the files of one disk.
/// </summary>
/// <param name="FilesChecked">
/// How many files were read and checked.
/// </param>
/// <param name="Infected">
/// The files with a virus.
/// </param>
/// <param name="NotChecked">
/// Files, folders and partitions that could not be checked, each with the reason. A disk with anything
/// here was not looked at completely.
/// </param>
/// <param name="Packed">
/// How many of the checked files are packed. A virus inside a packed file is not found.
/// </param>
public sealed record FileScanResult(int FilesChecked, IReadOnlyList<InfectedFile> Infected, IReadOnlyList<string> NotChecked, int Packed);

/// <summary>
/// Checks every file on an Amiga disk.
/// </summary>
/// <remarks>
/// RetroIO reads the disk; this class only asks it for folders and files. A file that cannot be read is
/// written down with the reason and the rest goes on: a damaged disk is often the one with the virus.
/// </remarks>
public static class FileScanner
{
    // Real disks are a few levels deep. The limit is for a damaged disk whose folders lead back to
    // themselves.
    private const int DeepestFolder = 100;

    /// <summary>
    /// Told about each file before it is checked.
    /// </summary>
    /// <param name="path">
    /// Where the file is on the Amiga disk.
    /// </param>
    /// <param name="number">
    /// Its number, counted from 1.
    /// </param>
    public delegate void Progress(string path, int number);

    /// <summary>
    /// Checks every file on a disk.
    /// </summary>
    /// <param name="disk">
    /// The disk, already opened. Nothing is written to it.
    /// </param>
    /// <param name="library">
    /// What knows the viruses.
    /// </param>
    /// <param name="progress">
    /// Told about each file; may be <see langword="null"/>.
    /// </param>
    /// <returns>
    /// What was found.
    /// </returns>
    public static FileScanResult Scan(IFileSystemDriver disk, IVirusLibrary library, Progress? progress = null)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(library);

        List<InfectedFile> infected = [];
        List<string> notChecked = [];
        int files = 0;
        int packed = 0;

        // Folders still to be read, the next one last.
        Stack<(string Path, int Depth)> folders = new();
        folders.Push(("/", 0));
        while (folders.TryPop(out (string Path, int Depth) folder))
        {
            DirectoryEntry[] entries;
            try
            {
                entries = disk.ListDirectory(folder.Path);
            }
            catch (Exception error) when (IsDiskError(error))
            {
                notChecked.Add(folder.Path + ": " + error.Message);
                continue;
            }

            for (int i = 0; i < entries.Length; i++)
            {
                FileMetadata entry = entries[i].Metadata;
                string path = folder.Path == "/" ? "/" + entries[i].Name : folder.Path + "/" + entries[i].Name;

                // A link leads to a file or folder that is met by its own name too.
                if (entry.FileType is "HARD LINK" or "SOFT LINK")
                {
                    continue;
                }

                if (entry.IsDirectory)
                {
                    if (folder.Depth >= DeepestFolder)
                    {
                        notChecked.Add(path + ": the folders go deeper than " + DeepestFolder + " levels; the disk is damaged");
                    }
                    else
                    {
                        folders.Push((path, folder.Depth + 1));
                    }

                    continue;
                }

                // RetroIO shows a partition whose file system it cannot read as something that is not a
                // folder. Its bytes are not a file and must not be judged as one.
                if (entry.HasProperty("PartitionNumber"))
                {
                    notChecked.Add(path + ": this partition has a file system that cannot be read (" + entry.FileType + ")");
                    continue;
                }

                progress?.Invoke(path, files + 1);
                try
                {
                    if (entry.Size > library.LargestFile)
                    {
                        notChecked.Add(path + ": too large to check (" + entry.Size.ToString("N0", System.Globalization.CultureInfo.InvariantCulture) + " bytes)");
                        continue;
                    }

                    byte[] content = disk.ReadFile(path);
                    FileCheck check = library.CheckFile(content);
                    files++;
                    if (check.IsVirus)
                    {
                        infected.Add(new InfectedFile(path, content.Length, check));
                    }
                    else if (IsPacked(content))
                    {
                        packed++;
                    }
                }
                catch (Exception error) when (IsDiskError(error) || error is VirusLibraryException)
                {
                    notChecked.Add(path + ": " + error.Message);
                }
            }
        }

        return new FileScanResult(files, infected, notChecked, packed);
    }

    // InvalidDataException (damage on the disk) is not an IOException.
    private static bool IsDiskError(Exception error) => error is IOException or InvalidDataException;

    /// <summary>
    /// Tells whether a file is packed in one of the ways that show at its start: LhA and LZX archives,
    /// PowerPacker data, and DMS and gzip files.
    /// </summary>
    /// <param name="content">
    /// The file.
    /// </param>
    /// <returns>
    /// <see langword="true"/> for such a file. A program that unpacks itself is not recognised.
    /// </returns>
    internal static bool IsPacked(ReadOnlySpan<byte> content)
    {
        if (content.Length < 8)
        {
            return false;
        }

        return content.Slice(2, 3).SequenceEqual("-lh"u8) && content[6] == (byte)'-'
            || content.StartsWith("PP20"u8)
            || content.StartsWith("LZX"u8)
            || content.StartsWith("DMS!"u8)
            || content.StartsWith("PK\x03\x04"u8)
            || (content[0] == 0x1F && content[1] == 0x8B);
    }
}
