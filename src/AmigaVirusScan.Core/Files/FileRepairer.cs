//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core;

/// <summary>
/// Takes viruses out of the files on a disk image, and deletes the files that are nothing but a virus.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="Plan"/> reads the disk and says for every infected file what would be done. <see cref="Repair"/>
/// does it, in a copy of the image. Every file that should not have changed is then compared with the one in
/// the image. Only when all are the same does the copy take the image's place, so an error or a power cut on
/// the way leaves the image as it was.
/// </para>
/// </remarks>
public static class FileRepairer
{
    /// <summary>
    /// Added to the name of the image for the copy of how it was before the repair.
    /// </summary>
    public const string BackupSuffix = ".before-repair.bak";

    private const string WorkSuffix = ".repair.tmp";

    // One virus can lie under another. No real file came near this in 633 tried ones (the most was 8).
    private const int MostViruses = 50;

    // BGS9 takes the place of the first program of the start-up script, and gives the program itself this name of
    // spaces, in devs or, on a disk without devs, in the main folder (Computer Virus Catalog, "BGS 9").
    private const string HiddenByBgs9 = "\u00A0\u00A0\u00A0   \u00A0   \u00A0";

    /// <summary>
    /// Finds the infected files of an image and works out what a repair would do. Changes nothing.
    /// </summary>
    /// <param name="path">
    /// The disk image, a floppy or a hard disk.
    /// </param>
    /// <param name="library">
    /// The library that knows the viruses.
    /// </param>
    /// <returns>
    /// The plan.
    /// </returns>
    /// <exception cref="RepairException">
    /// The files of this image cannot be repaired; the message says why.
    /// </exception>
    /// <exception cref="AdfFormatException">
    /// The file is not a disk image.
    /// </exception>
    /// <exception cref="IOException">
    /// The file cannot be read.
    /// </exception>
    public static FileRepairPlan Plan(string path, IVirusLibrary library)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(library);

        byte[]? tracks = ReadFloppy(path, null, out _, out int scrambled);
        using IFileSystemDriver disk = tracks is null ? OpenHardDisk(path, null) : OpenFloppy(tracks, readOnly: true);
        FileScanResult found = FileScanner.Scan(disk, library);
        FileRepairItem[] items = new FileRepairItem[found.Infected.Count];
        for (int i = 0; i < items.Length; i++)
        {
            items[i] = PlanFile(disk, tracks, library, found, found.Infected[i].Path);
        }

        return new FileRepairPlan(path, items, scrambled, tracks is null);
    }

    /// <summary>
    /// Works out how to put right picked files that the Saddam virus scrambled on a floppy. Changes nothing.
    /// </summary>
    /// <remarks>
    /// The virus library is not needed. Viruses in the files, and the virus itself, stay on the disk.
    /// </remarks>
    /// <param name="path">
    /// The disk image.
    /// </param>
    /// <param name="files">
    /// The files, by their path on the Amiga disk. Those that are not scrambled are passed over.
    /// </param>
    /// <returns>
    /// The plan. It has no work when none of the files is scrambled.
    /// </returns>
    /// <exception cref="RepairException">
    /// The files of this image cannot be put right; the message says why.
    /// </exception>
    /// <exception cref="AdfFormatException">
    /// The file is not a disk image.
    /// </exception>
    /// <exception cref="IOException">
    /// The image or a file on it cannot be read.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// A file is damaged in another way too.
    /// </exception>
    public static FileRepairPlan PlanUnscramble(string path, IReadOnlyList<string> files)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(files);

        // No file has a number of none, so this gives the floppy as it is.
        byte[] tracks = ReadFloppy(path, [], out _, out _)
            ?? throw new RepairException("Scrambled files can be put right on floppies only, not on hard disks.");
        List<string> names = [];
        List<byte[]> fingerprints = [];
        List<uint> chosen = [];
        byte[]? right = SaddamScrambling.Undo(tracks);
        if (right is not null)
        {
            using IFileSystemDriver raw = OpenFloppy(tracks, readOnly: true);
            using IFileSystemDriver whole = OpenFloppy(right, readOnly: true);
            for (int i = 0; i < files.Count; i++)
            {
                byte[] content = FileScanner.ReadFile(raw, whole, files[i], out bool wasScrambled);
                if (wasScrambled)
                {
                    names.Add(files[i]);
                    fingerprints.Add(SHA256.HashData(content));
                }
            }
        }

        // The blocks carry the number of their file and not its name. The right number is the one that makes the file whole.
        List<uint> numbers = names.Count == 0 ? [] : SaddamScrambling.Files(tracks);
        bool[] found = new bool[names.Count];
        for (int i = 0; i < numbers.Count && Array.IndexOf(found, false) >= 0; i++)
        {
            using IFileSystemDriver one = OpenFloppy(SaddamScrambling.Undo(tracks, [numbers[i]], out _)!, readOnly: true);
            for (int j = 0; j < found.Length; j++)
            {
                if (!found[j] && TryRead(one, names[j]) is byte[] now && SHA256.HashData(now).AsSpan().SequenceEqual(fingerprints[j]))
                {
                    found[j] = true;
                    if (!chosen.Contains(numbers[i]))
                    {
                        chosen.Add(numbers[i]);
                    }
                }
            }
        }

        int missing = Array.IndexOf(found, false);
        if (missing >= 0)
        {
            throw new RepairException("The scrambled blocks of " + DiskReport.Visible(names[missing]) + " were not found.");
        }

        int blocks = 0;
        if (chosen.Count > 0)
        {
            SaddamScrambling.Undo(tracks, chosen, out blocks);
        }

        return new FileRepairPlan(path, [], blocks, isHardDisk: false) { UnscrambledFiles = names, UnscrambledFingerprints = fingerprints, OnlyFiles = chosen };
    }

    /// <summary>
    /// Does what a plan says. The image as it was is always kept, under another name beside the new one.
    /// </summary>
    /// <param name="plan">
    /// The plan, from <see cref="Plan"/>.
    /// </param>
    /// <param name="deleteViruses">
    /// Whether files that are a virus as a whole are deleted. Without it they stay.
    /// </param>
    /// <returns>
    /// What was done.
    /// </returns>
    /// <exception cref="RepairException">
    /// The image is not the one the plan was made for, or the repaired copy was not right. The image is unchanged.
    /// </exception>
    /// <exception cref="IOException">
    /// A file could not be read or written. The image is unchanged.
    /// </exception>
    public static FileRepairResult Repair(FileRepairPlan plan, bool deleteViruses)
    {
        ArgumentNullException.ThrowIfNull(plan);

        // Behind a link the file itself is repaired; the link stays a link.
        string path = File.ResolveLinkTarget(plan.ImagePath, returnFinalTarget: true)?.FullName ?? plan.ImagePath;

        List<FileRepairItem> takenOut = [];
        List<FileRepairItem> deleted = [];
        List<FileRepairItem> left = [];
        for (int i = 0; i < plan.Items.Count; i++)
        {
            FileRepairItem item = plan.Items[i];
            (item.Step switch
            {
                FileRepairStep.TakeOut => takenOut,
                FileRepairStep.Delete when deleteViruses => deleted,
                _ => left,
            }).Add(item);
        }

        if (!plan.HasWork(deleteViruses))
        {
            return new FileRepairResult(takenOut, deleted, left, 0, null);
        }

        string? backupPath = ChangeImage(
            path,
            plan.OnlyFiles,
            disk => Change(disk, takenOut, deleted),
            (before, after) =>
            {
                Compare(before, after, Expected(before, takenOut, deleted), null);
                CheckUnscrambled(after, plan);
            },
            BackupSuffix,
            out int scrambled);
        return new FileRepairResult(takenOut, deleted, left, scrambled, backupPath);
    }

    internal delegate void DiskChange(IFileSystemDriver disk);

    internal delegate void DiskCheck(IFileSystemDriver before, IFileSystemDriver after);

    // Every change to an image goes this way: a copy is changed and compared, and only then takes the image's place. The
    // image as it was is kept when there is a suffix for its name; that name is given back.
    internal static string? ChangeImage(string path, List<uint>? onlyFiles, DiskChange change, DiskCheck check, string? backupSuffix, out int scrambled)
    {
        // Fails here, before any work, when the image is write-protected or another program has it open.
        FileOpener.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None).Dispose();

        string work = FreeName(path, WorkSuffix);
        try
        {
            File.Copy(path, work, overwrite: false);
            byte[]? tracks = ReadFloppy(path, onlyFiles, out byte[] tail, out scrambled);
            if (tracks is null)
            {
                using (FileStream copy = FileOpener.Open(work, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    using (IFileSystemDriver disk = OpenHardDisk(path, copy))
                    {
                        change(disk);
                    }
                }

                using IFileSystemDriver before = OpenHardDisk(path, null);
                using IFileSystemDriver after = OpenHardDisk(work, null);
                check(before, after);
            }
            else
            {
                byte[] changed = (byte[])tracks.Clone();
                using (IFileSystemDriver disk = OpenFloppy(changed, readOnly: false))
                {
                    change(disk);
                }

                using IFileSystemDriver before = OpenFloppy(tracks, readOnly: true);
                using IFileSystemDriver after = OpenFloppy(changed, readOnly: true);
                check(before, after);

                using FileStream copy = FileOpener.Open(work, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                copy.Write(changed);
                copy.Write(tail);
                copy.Flush(flushToDisk: true);
            }

            if (backupSuffix is not null)
            {
                return Swap(path, work, backupSuffix);
            }

            FileOpener.Move(work, path, replace: true);
            return null;
        }
        catch (InvalidDataException error)
        {
            throw new RepairException("The disk is damaged, so its files cannot be changed safely: " + error.Message);
        }
        finally
        {
            // Still there only when something went wrong.
            File.Delete(work);
        }
    }

    // ---------------------------------------------------------------------------------------
    // planning
    // ---------------------------------------------------------------------------------------

    private static FileRepairItem PlanFile(IFileSystemDriver disk, byte[]? tracks, IVirusLibrary library, FileScanResult found, string path)
    {
        byte[] old = disk.ReadFile(path);
        byte[] fingerprint = SHA256.HashData(old);
        string names = string.Empty;
        byte[] content = old;
        for (int times = 0; times < MostViruses; times++)
        {
            FileCheck check = library.CheckFile(content);
            if (!check.IsVirus)
            {
                // A program that could be started must still be one. A file that never could (damaged before, or no program at
                // all) is not worse without the virus.
                string wrong = AmigaProgram.WhyNotWhole(content);
                return wrong.Length == 0 || AmigaProgram.WhyNotWhole(old).Length != 0
                    ? new FileRepairItem(path, names, FileRepairStep.TakeOut, string.Empty) { Fingerprint = fingerprint, NewContent = content }
                    : Left(path, names, "What is left without the virus is not a program that works: " + wrong + ".");
            }

            // The same name twice is said once.
            names = names.Length == 0 ? check.Name : names.EndsWith(check.Name, StringComparison.Ordinal) ? names : names + ", " + check.Name;
            if (check.Kind != AmigaFileKind.LinkVirus)
            {
                return PlanDelete(disk, tracks, found, new FileRepairItem(path, names, FileRepairStep.Delete, string.Empty) { Fingerprint = fingerprint });
            }

            // Some of its blocks may be those of another file, and a changed file is written anew.
            if (AmigaDisk.DamageOfFile(disk, path) is { Length: > 0 } damage)
            {
                return Left(path, names, char.ToUpperInvariant(damage[0]) + damage[1..].TrimEnd('.') + ".");
            }

            FileRepair repair = library.RepairFile(content);
            if (repair.Content is null)
            {
                return Left(path, names, repair.Problem);
            }

            content = repair.Content;
        }

        return Left(path, names, "There is no end to the viruses in it.");
    }

    private static FileRepairItem Left(string path, string virus, string why) => new(path, virus, FileRepairStep.Leave, why);

    // Deleting the file is not always enough: some viruses take the place of a program that the disk starts with, or
    // add a line to the start-up script. The disk would then stop at start-up with an error.
    private static FileRepairItem PlanDelete(IFileSystemDriver disk, byte[]? tracks, FileScanResult found, FileRepairItem item)
    {
        string root = RootOf(disk, item.Path);

        // The scrambled files on a hard disk are not put right, and only the virus itself could still read them.
        if (tracks is null && item.Virus.StartsWith("Saddam", StringComparison.Ordinal))
        {
            return item with { Step = FileRepairStep.Leave, Note = "Files it has scrambled can be read only with it, and on a hard disk they are not put right here." };
        }

        if (item.Virus.StartsWith("BGS9", StringComparison.Ordinal))
        {
            string[] places = [root + "/devs/" + HiddenByBgs9, root + "/" + HiddenByBgs9];
            for (int i = 0; i < places.Length; i++)
            {
                // The same name was given to empty files to keep the virus away, so it must be a program.
                if (disk.GetMetadata(places[i]) is { IsDirectory: false } && !IsInfected(found, places[i])
                    && TryRead(disk, places[i]) is byte[] original && AmigaProgram.WhyNotWhole(original).Length == 0)
                {
                    return item with { HiddenOriginal = places[i], Note = "The program whose place it took is put back." };
                }
            }
        }

        string script = root + "/s/startup-sequence";
        if (disk.GetMetadata(script) is not { IsDirectory: false } || TryRead(disk, script) is not byte[] text)
        {
            return item;
        }

        string name = item.Path.Substring(root.Length + 1);
        if (StartsWithLineOf(name, text))
        {
            byte[]? restored = WithoutLineOf(name, text, tracks);
            return restored is null
                ? item with { Note = "s/startup-sequence still has a line that starts it. Take that line out on an Amiga." }
                : item with { Script = script, NewScript = restored, Note = "Its line in s/startup-sequence is taken out." };
        }

        return Starts(text, name)
            ? item with { Note = "s/startup-sequence starts it, so the disk may stop there when it is started." }
            : item;
    }

    private static bool IsInfected(FileScanResult found, string path)
    {
        for (int i = 0; i < found.Infected.Count; i++)
        {
            if (string.Equals(found.Infected[i].Path, path, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    // The main folder of the file system a file is on: nothing for a floppy, the partition on a hard disk that has them.
    private static string RootOf(IFileSystemDriver disk, string path)
    {
        int end = path.IndexOf('/', 1);
        if (end < 0)
        {
            return string.Empty;
        }

        string first = path.Substring(0, end);
        return disk.GetMetadata(first)?.HasProperty("PartitionNumber") == true ? first : string.Empty;
    }

    // Butonic calls itself by a name of A0h characters, and puts that name, a space, 9Bh, "A" and a line end before the
    // first line of the script (Computer Virus Catalog, "JEFF BUTONIC 3.0").
    private static bool StartsWithLineOf(string name, ReadOnlySpan<byte> text)
    {
        if (name.AsSpan().Trim("\u00A0 ").Length != 0 || text.Length < name.Length + 2)
        {
            return false;
        }

        for (int i = 0; i < name.Length; i++)
        {
            if (text[i] != name[i])
            {
                return false;
            }
        }

        return text[name.Length] == (byte)' ' && text[name.Length + 1] == 0x9B;
    }

    // The virus does not change the length in the file's header, so the end of the script cannot be read as a file any
    // more. On a disk of the Old File System the data block has a length of its own, and there the whole text is found.
    private static byte[]? WithoutLineOf(string name, ReadOnlySpan<byte> text, ReadOnlySpan<byte> tracks)
    {
        const int BlockSize = 512;
        const int HeadSize = 24;
        int line = name.Length + 4;
        for (int at = 0; at + BlockSize <= tracks.Length; at += BlockSize)
        {
            ReadOnlySpan<byte> block = tracks.Slice(at, BlockSize);
            if (block[..4].SequenceEqual("\0\0\0\x08"u8) // a data block
                && System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(block.Slice(8)) == 1 // the first of its file
                && System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(block.Slice(12)) == text.Length + line
                && text.Length + line <= BlockSize - HeadSize
                && block.Slice(HeadSize, text.Length).SequenceEqual(text)
                && block[HeadSize + line - 1] == (byte)'\n')
            {
                return block.Slice(HeadSize + line, text.Length).ToArray();
            }
        }

        return null;
    }

    // Looks for a line whose first word is the file.
    private static bool Starts(ReadOnlySpan<byte> text, string name)
    {
        while (text.Length > 0)
        {
            int end = text.IndexOf((byte)'\n');
            ReadOnlySpan<byte> line = end < 0 ? text : text[..end];
            text = end < 0 ? default : text[(end + 1)..];
            string words = System.Text.Encoding.Latin1.GetString(line).TrimStart(' ', '\t');
            char stop = ' ';
            if (words.StartsWith('"'))
            {
                words = words.Substring(1);
                stop = '"';
            }

            int length = words.IndexOf(stop, StringComparison.Ordinal);
            string word = length < 0 ? words : words.Substring(0, length);
            if (word.StartsWith("c:", StringComparison.OrdinalIgnoreCase))
            {
                word = "c/" + word.Substring(2);
            }

            word = word.Substring(word.IndexOf(':', StringComparison.Ordinal) + 1);
            if (word.Equals(name, StringComparison.OrdinalIgnoreCase) || ("c/" + word).Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    // ---------------------------------------------------------------------------------------
    // changing and comparing
    // ---------------------------------------------------------------------------------------

    private static void Change(IFileSystemDriver disk, List<FileRepairItem> takenOut, List<FileRepairItem> deleted)
    {
        for (int i = 0; i < takenOut.Count; i++)
        {
            CheckSame(disk, takenOut[i]);
            Write(disk, takenOut[i].Path, takenOut[i].NewContent!);
        }

        for (int i = 0; i < deleted.Count; i++)
        {
            FileRepairItem item = deleted[i];
            CheckSame(disk, item);
            Allow(disk, item.Path, AmigaFloppyDriver.DeleteKey);
            disk.DeleteFile(item.Path);
            if (item.HiddenOriginal is not null)
            {
                disk.RenameFile(item.HiddenOriginal, item.Path);
            }

            if (item.Script is not null)
            {
                Write(disk, item.Script, item.NewScript!);
            }
        }
    }

    private static void CheckSame(IFileSystemDriver disk, FileRepairItem item)
    {
        if (!SHA256.HashData(disk.ReadFile(item.Path)).AsSpan().SequenceEqual(item.Fingerprint))
        {
            throw new RepairException(item.ShownPath + " is not the file it was when the disk was looked at. Scan the disk again.");
        }
    }

    private static void CheckUnscrambled(IFileSystemDriver disk, FileRepairPlan plan)
    {
        for (int i = 0; i < plan.UnscrambledFiles.Count; i++)
        {
            string file = plan.UnscrambledFiles[i];
            if (TryRead(disk, file) is not byte[] now || !SHA256.HashData(now).AsSpan().SequenceEqual(plan.UnscrambledFingerprints[i]))
            {
                throw new RepairException(DiskReport.Visible(file) + " is not the file it was when the disk was looked at. The image is unchanged.");
            }
        }
    }

    // Protection, comment and date stay as they were.
    private static void Write(IFileSystemDriver disk, string path, byte[] content)
    {
        IExtendedAttributeSupport attributes = (IExtendedAttributeSupport)disk;
        IDictionary<string, object>? old = attributes.GetFileProperties(path);
        Allow(disk, path, AmigaFloppyDriver.WriteKey);
        if (old is null)
        {
            disk.WriteFile(path, content);
        }
        else
        {
            attributes.WriteFileWithProperties(path, content, old);
        }
    }

    internal static void Allow(IFileSystemDriver disk, string path, string key)
        => ((IExtendedAttributeSupport)disk).SetFileProperties(path, new Dictionary<string, object> { [key] = true });

    // What a repair leaves of the files it changes: the new content, or null for one that is gone.
    private static Dictionary<string, byte[]?> Expected(IFileSystemDriver before, List<FileRepairItem> takenOut, List<FileRepairItem> deleted)
    {
        Dictionary<string, byte[]?> expected = new(StringComparer.Ordinal);
        for (int i = 0; i < takenOut.Count; i++)
        {
            expected[takenOut[i].Path] = takenOut[i].NewContent;
        }

        for (int i = 0; i < deleted.Count; i++)
        {
            FileRepairItem item = deleted[i];
            expected[item.Path] = null;
            if (item.HiddenOriginal is not null)
            {
                expected[item.Path] = before.ReadFile(item.HiddenOriginal);
                expected[item.HiddenOriginal] = null;
            }

            if (item.Script is not null)
            {
                // The name as the disk has it: the script is found whatever capitals it is written with.
                expected[NameOnDisk(before, item.Script)] = item.NewScript;
            }
        }

        return expected;
    }

    // Goes through both disks, folder by folder. What was to change must have changed, and nothing else. The one file in
    // renamed, when there is one, must have its new name and its old content.
    internal static void Compare(IFileSystemDriver before, IFileSystemDriver after, Dictionary<string, byte[]?> expected, (string Path, string NewName)? renamed)
    {
        Stack<(string Path, int Depth)> folders = new();
        folders.Push(("/", 0));
        while (folders.TryPop(out (string Path, int Depth) folder))
        {
            DirectoryEntry[]? old = TryList(before, folder.Path);
            if (old is null)
            {
                continue; // it could not be read before either
            }

            DirectoryEntry[] now = after.ListDirectory(folder.Path);

            // How many entries there are of each name: a damaged disk can have two of one.
            Dictionary<string, int> names = new(StringComparer.Ordinal);
            for (int i = 0; i < now.Length; i++)
            {
                names[now[i].Name] = names.GetValueOrDefault(now[i].Name) + 1;
            }

            int gone = 0;
            for (int i = 0; i < old.Length; i++)
            {
                string path = old[i].Metadata.Path;
                string placeNow = path;
                bool changed = expected.TryGetValue(path, out byte[]? content);
                if (changed && content is null)
                {
                    gone++; // the number of entries at the end says whether it is
                    continue;
                }

                string name = old[i].Name;
                if (renamed is not null && renamed.Value.Path == path)
                {
                    name = renamed.Value.NewName;
                    placeNow = folder.Path == "/" ? "/" + name : folder.Path + "/" + name;
                }

                int left = names.GetValueOrDefault(name);
                if (left == 0)
                {
                    throw NotRight(path);
                }

                names[name] = left - 1;

                if (old[i].Metadata.IsDirectory)
                {
                    if (folder.Depth < FileScanner.DeepestFolder)
                    {
                        folders.Push((path, folder.Depth + 1));
                    }

                    continue;
                }

                // A file that cannot be read has nothing to compare. A link gives the file it leads to, which can be a changed one.
                if (old[i].Metadata.FileType is "HARD LINK" or "SOFT LINK" || (content ?? TryRead(before, path)) is not byte[] right)
                {
                    continue;
                }

                if (TryRead(after, placeNow) is not byte[] written || !written.AsSpan().SequenceEqual(right))
                {
                    throw NotRight(path);
                }
            }

            if (now.Length != old.Length - gone)
            {
                throw NotRight(folder.Path);
            }
        }
    }

    private static RepairException NotRight(string path)
        => new("The repaired copy was not right (" + DiskReport.Visible(path) + "), so it was thrown away. The image is unchanged.");

    private static string NameOnDisk(IFileSystemDriver disk, string path)
    {
        string name = string.Empty;
        string[] parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            DirectoryEntry[] entries = disk.ListDirectory(name.Length == 0 ? "/" : name);
            string part = parts[i];
            for (int j = 0; j < entries.Length; j++)
            {
                if (entries[j].Name.Equals(part, StringComparison.OrdinalIgnoreCase))
                {
                    part = entries[j].Name;
                    break;
                }
            }

            name += "/" + part;
        }

        return name;
    }

    private static byte[]? TryRead(IFileSystemDriver disk, string path)
    {
        try
        {
            return disk.ReadFile(path);
        }
        catch (Exception error) when (FileScanner.IsDiskError(error))
        {
            return null;
        }
    }

    private static DirectoryEntry[]? TryList(IFileSystemDriver disk, string path)
    {
        try
        {
            return disk.ListDirectory(path);
        }
        catch (Exception error) when (FileScanner.IsDiskError(error))
        {
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------
    // the image
    // ---------------------------------------------------------------------------------------

    // The whole tracks of a floppy with scrambled blocks put right, or null for a hard disk. The tail is what lies after
    // the last whole track in some images; it goes back as it was. With the numbers of files only their blocks are put right.
    private static byte[]? ReadFloppy(string path, List<uint>? onlyFiles, out byte[] tail, out int scrambledBlocks)
    {
        tail = [];
        scrambledBlocks = 0;
        if (!AmigaDisk.CanBeFloppy(path))
        {
            using IFileSystemDriver? disk = AmigaDisk.OpenHardDisk(path);
            if (disk is not null || path.EndsWith(".hdf", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
        }

        AdfImage image = AdfImage.Load(path);
        if (image.Container != AdfContainer.Plain)
        {
            throw new RepairException(AdfImage.WhyNotChanged(image.Container));
        }

        ReadOnlySpan<byte> tracks = AmigaDisk.WholeTracks(image);
        tail = image.Data.Slice(tracks.Length).ToArray();
        byte[]? right = SaddamScrambling.Undo(tracks, onlyFiles, out scrambledBlocks);
        return right ?? tracks.ToArray();
    }

    private static AmigaFloppyDriver OpenFloppy(byte[] tracks, bool readOnly)
        => AmigaDisk.OpenFloppy(tracks, readOnly, out string whyNot) ?? throw new RepairException(whyNot);

    // Opens the image, or the copy of it that is being changed.
    private static AmigaHardDiskDriver OpenHardDisk(string path, FileStream? copy)
        => AmigaDisk.OpenHardDisk(path, copy) ?? throw new RepairException("The hard disk image has no Amiga file system that can be read.");

    private static string FreeName(string path, string suffix)
    {
        string name = path + suffix;
        for (int i = 1; File.Exists(name); i++)
        {
            name = path + suffix + "." + i.ToString(CultureInfo.InvariantCulture);
        }

        return name;
    }

    // Puts the finished copy in the place of the image. The old image itself becomes the backup.
    private static string Swap(string path, string work, string backupSuffix)
    {
        string kept = FreeName(path, backupSuffix);
        FileOpener.Move(path, kept, replace: false);
        try
        {
            FileOpener.Move(work, path, replace: false);
        }
        catch
        {
            FileOpener.Move(kept, path, replace: false);
            throw;
        }

        return kept;
    }
}
