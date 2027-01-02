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
using RetroIO.Storage.Formats.Images;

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

    /// <summary>
    /// <see langword="true"/> when it cannot be repaired where it is: it lies in an archive or in a disk image
    /// that is itself a file on the disk, it is such a disk image, or it is packed by PowerPacker or by
    /// Rob Northen's program.
    /// </summary>
    public bool IsInside { get; init; }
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
/// How many of the checked files are packed and could not be opened. A virus inside such a file is not found.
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

    /// <summary>
    /// How many disk images among the files have a boot block that is not known and behaves like a virus.
    /// </summary>
    public int Suspicious { get; init; }

    /// <summary>
    /// How many archives and disk images among the files were opened and looked through.
    /// </summary>
    public int Opened { get; init; }

    /// <summary>
    /// How many of the checked files are packed by PowerPacker or by Rob Northen's program and were unpacked in memory to be checked.
    /// </summary>
    public int Unpacked { get; init; }

    /// <summary>
    /// The checked files whose contents are damaged on the disk, each with what is wrong. A virus that lay in
    /// the lost part is not found.
    /// </summary>
    public IReadOnlyList<string> Damaged { get; init; } = [];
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

    // An archive in an archive in an archive: real ones stop at two. The limit is for one made to never end.
    private const int DeepestInside = 5;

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
    /// <param name="inside">
    /// Judges the boot blocks of disk images among the files. With it, archives and floppy images that lie on
    /// the disk as files are opened, and the files in them are checked too. Without it they are checked as files only.
    /// </param>
    /// <param name="damage">
    /// What is known to be wrong with the disk or archive as a whole; empty when nothing is.
    /// </param>
    /// <returns>
    /// What was found.
    /// </returns>
    public static FileScanResult Scan(IFileSystemDriver disk, IVirusLibrary library, Progress? progress = null, IFileSystemDriver? unscrambled = null, BootBlockScanner? inside = null, string damage = "")
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(library);
        ArgumentNullException.ThrowIfNull(damage);

        Findings found = new();
        if (damage.Length > 0)
        {
            found.AddDamage("/", damage);
        }

        Walk(disk, unscrambled, library, progress, inside, found, string.Empty, 0);
        return new FileScanResult(found.Files, found.Infected, found.NotChecked, found.Packed)
        {
            All = found.All,
            Scrambled = found.Scrambled,
            Suspicious = found.Suspicious,
            Opened = found.Opened,
            Unpacked = found.Unpacked,
            Damaged = found.Damaged,
        };
    }

    // What was found so far, on the disk and in what lies on it.
    private sealed class Findings
    {
        public readonly List<InfectedFile> Infected = [];
        public readonly List<string> NotChecked = [];
        public readonly List<ScannedFile> All = [];
        public int Files;
        public int Packed;
        public int Scrambled;
        public int Suspicious;
        public int Opened;
        public int Unpacked;
        public readonly List<string> Damaged = [];

        public void AddDamage(string path, string damage)
        {
            string why = damage + "; what comes after that is not known";
            NotChecked.Add(path + ": " + why);
            All.Add(new ScannedFile(path, 0, ScannedFileState.NotChecked, why) { IsFolder = true, IsInside = path != "/" });
        }

        // The other files of the folder are checked, so this stands beside them: in the folder, under no name.
        public void AddFolderDamage(string folder, string damage, bool isInside)
        {
            NotChecked.Add(folder + ": " + damage);
            All.Add(new ScannedFile(folder.EndsWith('/') ? folder : folder + "/", 0, ScannedFileState.NotChecked, damage) { IsFolder = true, IsInside = isInside });
        }
    }

    // Goes through one disk or archive. For one that is itself a file, holder is its path and level how many are around it.
    private static void Walk(
        IFileSystemDriver disk,
        IFileSystemDriver? unscrambled,
        IVirusLibrary library,
        Progress? progress,
        BootBlockScanner? inside,
        Findings found,
        string holder,
        int level)
    {
        List<string> notChecked = found.NotChecked;
        List<ScannedFile> all = found.All;
        bool isInside = level > 0;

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
                hidden = DoubleNames.Find(disk, entries);
                string damage = AmigaDisk.DamageIn(disk, folder.Path);
                if (damage.Length > 0)
                {
                    found.AddFolderDamage(isInside && folder.Path == "/" ? holder : holder + folder.Path, damage, isInside);
                }
            }
            catch (Exception error) when (IsDiskError(error))
            {
                string shown = isInside && folder.Path == "/" ? holder : holder + folder.Path;
                notChecked.Add(shown + ": " + error.Message);
                all.Add(new ScannedFile(shown, 0, ScannedFileState.NotChecked, error.Message) { IsFolder = true, IsInside = isInside });
                continue;
            }

            for (int i = 0; i < entries.Length; i++)
            {
                FileMetadata entry = entries[i].Metadata;
                string onDisk = entry.Path;
                string path = holder + onDisk;

                if (hidden is not null && hidden.Contains(i))
                {
                    notChecked.Add(path + ": " + DoubleNames.Reason);
                    all.Add(new ScannedFile(path, entry.Size, ScannedFileState.NotChecked, DoubleNames.Reason) { IsFolder = entry.IsDirectory, IsInside = isInside });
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
                        all.Add(new ScannedFile(path, 0, ScannedFileState.NotChecked, why) { IsFolder = true, IsInside = isInside });
                    }
                    else
                    {
                        folders.Push((onDisk, folder.Depth + 1));
                    }

                    continue;
                }

                // RetroIO shows a partition whose file system it cannot read as something that is not a
                // folder. Its bytes are not a file and must not be judged as one.
                if (entry.HasProperty("PartitionNumber"))
                {
                    string why = "this partition has a file system that cannot be read (" + entry.FileType + ")";
                    notChecked.Add(path + ": " + why);
                    all.Add(new ScannedFile(path, 0, ScannedFileState.NotChecked, why) { IsFolder = true, IsInside = isInside });
                    continue;
                }

                progress?.Invoke(path, found.Files + 1);
                try
                {
                    if (entry.Size > library.LargestFile)
                    {
                        string why = "too large to check (" + entry.Size.ToString("N0", System.Globalization.CultureInfo.InvariantCulture) + " bytes)";
                        notChecked.Add(path + ": " + why);
                        all.Add(new ScannedFile(path, (long)entry.Size, ScannedFileState.NotChecked, why) { IsInside = isInside });
                        continue;
                    }

                    byte[] content = ReadFile(disk, unscrambled, onDisk, out bool wasScrambled);
                    string damage = AmigaDisk.DamageOfFile(wasScrambled ? unscrambled! : disk, onDisk);
                    if (damage.Length > 0)
                    {
                        found.Damaged.Add(path + ": " + damage);
                    }

                    int size = content.Length;
                    FileCheck check = library.CheckFile(content);
                    bool unpacked = inside is not null && !check.IsVirus && TryUnpack(ref content, library.LargestFile);
                    if (unpacked)
                    {
                        // What came out is looked at from here on. It can be a disk image or an archive too.
                        check = library.CheckFile(content);
                        found.Unpacked++;
                    }

                    found.Files++;
                    if (wasScrambled)
                    {
                        found.Scrambled++;
                    }

                    ScannedFileState state = ScannedFileState.NoVirus;
                    string detail = string.Empty;
                    AdfImage? floppy = inside is null || level >= DeepestInside ? null : FloppyIn(path, content);
                    if (floppy is not null && !check.IsVirus)
                    {
                        ScanResult boot = inside!.Scan(floppy);
                        if (boot.Verdict == ScanVerdict.Virus)
                        {
                            check = new FileCheck(AmigaFileKind.BootBlockVirus, boot.Title);
                        }
                        else if (boot.Verdict == ScanVerdict.Suspicious)
                        {
                            state = ScannedFileState.Suspicious;
                            detail = boot.Title;
                            found.Suspicious++;
                        }
                    }

                    using IFileSystemDriver? held = floppy is not null ? OpenFloppy(floppy)
                        : inside is not null && level < DeepestInside && AmigaDisk.IsArchive(content) ? OpenArchive(content, path, found) : null;
                    if (check.IsVirus)
                    {
                        state = ScannedFileState.Infected;
                        detail = check.Name;
                        found.Infected.Add(new InfectedFile(path, size, check) { IsInside = isInside || unpacked || check.Kind == AmigaFileKind.BootBlockVirus });
                    }
                    else if (held is null && floppy is null && IsPacked(content))
                    {
                        state = ScannedFileState.Packed;
                        found.Packed++;
                    }

                    if (floppy is { Missing.Length: > 0 })
                    {
                        damage = "it does not hold the whole floppy, so the files in it were not checked: " + floppy.Missing;
                        notChecked.Add(path + ": " + damage);
                    }

                    all.Add(new ScannedFile(path, size, state, detail)
                    {
                        IsScrambled = wasScrambled,
                        IsInside = isInside || (unpacked && check.IsVirus) || check.Kind == AmigaFileKind.BootBlockVirus,
                        IsOpened = held is not null,
                        IsUnpacked = unpacked,
                        Damage = damage,
                    });
                    if (held is not null)
                    {
                        found.Opened++;
                        using IFileSystemDriver? right = floppy is null ? null : AmigaDisk.OpenUnscrambled(floppy);
                        Walk(held, right, library, progress, inside, found, path, level + 1);
                    }
                }
                catch (Exception error) when (IsDiskError(error) || error is VirusLibraryException)
                {
                    notChecked.Add(path + ": " + error.Message);
                    all.Add(new ScannedFile(path, (long)entry.Size, ScannedFileState.NotChecked, error.Message) { IsInside = isInside });
                }
            }
        }
    }

    // Takes what is in a file packed by PowerPacker or by Rob Northen's program. One that only starts like that stays what it is.
    private static bool TryUnpack(ref byte[] content, int largest)
    {
        bool isPowerPacked = PowerPackerFile.IsPacked(content);

        // Bytes may follow what Rob Northen's program packed. The disks of some games begin with such a file; they stay disks.
        if (!isPowerPacked && (AmigaDisk.HasFloppySize(content.Length) || !RobNorthenFile.IsPacked(content)))
        {
            return false;
        }

        try
        {
            byte[] plain = isPowerPacked ? PowerPackerFile.Unpack(content) : RobNorthenFile.Unpack(content);
            if (plain.Length > largest)
            {
                return false;
            }

            content = plain;
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    // The file as a floppy, or null when it is none.
    private static AdfImage? FloppyIn(string path, byte[] content)
    {
        if (!AmigaDisk.HasFloppySize(content.Length) && !content.AsSpan().StartsWith("DMS!"u8) && !(content.Length > 2 && content[0] == 0x1F && content[1] == 0x8B && ImageFiles.HasImageEnding(path)))
        {
            return null;
        }

        try
        {
            AdfImage image = AdfImage.FromBytes(path, content);
            return image.TracksInOwnFormat > 0 ? null : image;
        }
        catch (AdfFormatException)
        {
            // It only has the size or the name of one. It was checked as the file it is.
            return null;
        }
    }

    // Null when there is no AmigaDOS file system on it, as on many games. Its boot block is judged all the same.
    // Nor when a part of it is missing: the files that lie there would be checked as zeros.
    private static IFileSystemDriver? OpenFloppy(AdfImage image) => image.Missing.Length > 0 ? null : AmigaDisk.OpenFloppy(image, out _);

    // Null when it only starts like an archive; it is then counted as a packed file that was not opened.
    private static IFileSystemDriver? OpenArchive(byte[] content, string path, Findings found)
    {
        try
        {
            IFileSystemDriver archive = AmigaDisk.OpenArchive(new MemoryStream(content, writable: false), out string damage);
            if (damage.Length > 0)
            {
                found.AddDamage(path, damage);
            }

            return archive;
        }
        catch (InvalidDataException)
        {
            return null;
        }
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
    /// DMS, ZIP and gzip files, and data packed by PowerPacker (with a password too), Rob Northen's packer, Imploder and XPK.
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
            || content.StartsWith("PX20"u8) // PowerPacker with a password
            || content.StartsWith("RNC"u8) && content[3] is 1 or 2 // Rob Northen: the fourth byte is the method, 0 for not packed
            || content.StartsWith("IMP!"u8)
            || content.StartsWith("XPKF"u8)
            || content.StartsWith("LZX"u8)
            || content.StartsWith("DMS!"u8)
            || content.StartsWith("PK\x03\x04"u8)
            || (content[0] == 0x1F && content[1] == 0x8B);
    }
}
