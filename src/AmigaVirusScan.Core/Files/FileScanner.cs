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
public sealed record FileScanResult(int FilesChecked, IReadOnlyList<InfectedFile> Infected, IReadOnlyList<string> NotChecked, int Packed)
{
    /// <summary>
    /// Every file that was met, in the order met, and the folders that could not be read.
    /// </summary>
    public IReadOnlyList<ScannedFile> All { get; init; } = [];

    /// <summary>
    /// How many of the checked files the Saddam virus had scrambled.
    /// </summary>
    public int Scrambled { get; init; }
}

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
    internal const int DeepestFolder = 100;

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
    /// <param name="unscrambled">
    /// The same disk with the blocks unscrambled that the Saddam virus had scrambled; <see langword="null"/> when
    /// there are none. A file that cannot be read from <paramref name="disk"/> is read from here.
    /// </param>
    /// <returns>
    /// What was found.
    /// </returns>
    public static FileScanResult Scan(IFileSystemDriver disk, IVirusLibrary library, Progress? progress = null, IFileSystemDriver? unscrambled = null)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(library);

        List<InfectedFile> infected = [];
        List<string> notChecked = [];
        List<ScannedFile> all = [];
        int scrambled = 0;
        int files = 0;
        int packed = 0;

        // Folders still to be read, the next one last.
        Stack<(string Path, int Depth)> folders = new();
        folders.Push(("/", 0));
        while (folders.TryPop(out (string Path, int Depth) folder))
        {
            DirectoryEntry[] entries;
            HashSet<int>? hidden;
            try
            {
                entries = disk.ListDirectory(folder.Path);
                hidden = DoubleNames.Find(disk, folder.Path, entries);
            }
            catch (Exception error) when (IsDiskError(error))
            {
                notChecked.Add(folder.Path + ": " + error.Message);
                all.Add(new ScannedFile(folder.Path, 0, ScannedFileState.NotChecked, error.Message) { IsFolder = true });
                continue;
            }

            for (int i = 0; i < entries.Length; i++)
            {
                FileMetadata entry = entries[i].Metadata;
                string path = folder.Path == "/" ? "/" + entries[i].Name : folder.Path + "/" + entries[i].Name;

                if (hidden is not null && hidden.Contains(i))
                {
                    notChecked.Add(path + ": " + DoubleNames.Reason);
                    all.Add(new ScannedFile(path, entry.Size, ScannedFileState.NotChecked, DoubleNames.Reason) { IsFolder = entry.IsDirectory });
                    continue;
                }

                // A link leads to a file or folder that is met by its own name too.
                if (entry.FileType is "HARD LINK" or "SOFT LINK")
                {
                    continue;
                }

                if (entry.IsDirectory)
                {
                    if (folder.Depth >= DeepestFolder)
                    {
                        string why = "the folders go deeper than " + DeepestFolder + " levels; the disk is damaged";
                        notChecked.Add(path + ": " + why);
                        all.Add(new ScannedFile(path, 0, ScannedFileState.NotChecked, why) { IsFolder = true });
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
                    string why = "this partition has a file system that cannot be read (" + entry.FileType + ")";
                    notChecked.Add(path + ": " + why);
                    all.Add(new ScannedFile(path, 0, ScannedFileState.NotChecked, why) { IsFolder = true });
                    continue;
                }

                progress?.Invoke(path, files + 1);
                try
                {
                    if (entry.Size > library.LargestFile)
                    {
                        string why = "too large to check (" + entry.Size.ToString("N0", System.Globalization.CultureInfo.InvariantCulture) + " bytes)";
                        notChecked.Add(path + ": " + why);
                        all.Add(new ScannedFile(path, (long)entry.Size, ScannedFileState.NotChecked, why));
                        continue;
                    }

                    byte[] content = ReadFile(disk, unscrambled, path, out bool wasScrambled);
                    FileCheck check = library.CheckFile(content);
                    files++;
                    if (wasScrambled)
                    {
                        scrambled++;
                    }

                    ScannedFileState state = ScannedFileState.NoVirus;
                    if (check.IsVirus)
                    {
                        state = ScannedFileState.Infected;
                        infected.Add(new InfectedFile(path, content.Length, check));
                    }
                    else if (IsPacked(content))
                    {
                        state = ScannedFileState.Packed;
                        packed++;
                    }

                    all.Add(new ScannedFile(path, content.Length, state, check.IsVirus ? check.Name : string.Empty) { IsScrambled = wasScrambled });
                }
                catch (Exception error) when (IsDiskError(error) || error is VirusLibraryException)
                {
                    notChecked.Add(path + ": " + error.Message);
                    all.Add(new ScannedFile(path, (long)entry.Size, ScannedFileState.NotChecked, error.Message));
                }
            }
        }

        return new FileScanResult(files, infected, notChecked, packed) { All = all, Scrambled = scrambled };
    }

    // A file with scrambled blocks cannot be read from the disk itself: the reader refuses blocks whose type or
    // checksum is wrong. When it can be read from the unscrambled copy, the virus was the reason; when not, the
    // first error stands.
    internal static byte[] ReadFile(IFileSystemDriver disk, IFileSystemDriver? unscrambled, string path, out bool wasScrambled)
    {
        wasScrambled = false;
        try
        {
            return disk.ReadFile(path);
        }
        catch (InvalidDataException) when (unscrambled is not null)
        {
            byte[]? content = TryRead(unscrambled, path);
            if (content is null)
            {
                throw;
            }

            wasScrambled = true;
            return content;
        }
    }

    private static byte[]? TryRead(IFileSystemDriver disk, string path)
    {
        try
        {
            return disk.ReadFile(path);
        }
        catch (Exception error) when (IsDiskError(error))
        {
            return null;
        }
    }

    // InvalidDataException (damage on the disk) is not an IOException.
    internal static bool IsDiskError(Exception error) => error is IOException or InvalidDataException;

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
