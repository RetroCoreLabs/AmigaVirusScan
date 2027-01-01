//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core;

/// <summary>
/// Opens Amiga disk images and LhA and LZX archives with RetroIO, always for reading only.
/// </summary>
public static class AmigaDisk
{
    // One cylinder of a double density floppy: 2 tracks of 11 sectors of 512 bytes.
    private const int CylinderSize = 2 * 11 * 512;

    // A floppy has 80 cylinders, and drives can step a few further; copies with 81 and 82 exist.
    private const int LargestFloppy = 84 * 2 * CylinderSize;

    /// <summary>
    /// Tells whether a file is to be read as a floppy.
    /// </summary>
    /// <remarks>
    /// The size alone does not say it: a floppy copied with extra tracks is larger than usual, and a small
    /// hard disk can be smaller than a floppy.
    /// </remarks>
    /// <param name="path">
    /// The file.
    /// </param>
    /// <returns>
    /// <see langword="false"/> for a file that is larger than any floppy, is called .hdf, or starts with a
    /// hard disk's partition table.
    /// </returns>
    /// <exception cref="IOException">
    /// The file could not be read.
    /// </exception>
    public static bool CanBeFloppy(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (path.EndsWith(".hdf", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        using FileStream stream = FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Span<byte> start = stackalloc byte[4];
        return stream.Length <= LargestFloppy
            && (stream.ReadAtLeast(start, 4, throwOnEndOfStream: false) < 4 || !start.SequenceEqual("RDSK"u8));
    }

    /// <summary>
    /// Tells whether a file is an LhA (.lha, .lzh) or LZX archive (.lzx), by its content.
    /// </summary>
    /// <param name="start">
    /// The file, or at least its first 7 bytes.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when the name of a packing method stands where the first header of an LhA archive has it,
    /// such as <c>-lh5-</c>, or when the file starts with <c>LZX</c>.
    /// </returns>
    public static bool IsArchive(ReadOnlySpan<byte> start)
        => IsLzx(start) || start.Length >= 7 && start[2] == (byte)'-' && start[3] == (byte)'l' && start[4] is (byte)'h' or (byte)'z' && start[6] == (byte)'-';

    private static bool IsLzx(ReadOnlySpan<byte> start) => start.StartsWith("LZX"u8);

    /// <summary>
    /// Tells whether a file is an LhA (.lha, .lzh) or LZX archive (.lzx), by its content.
    /// </summary>
    /// <param name="path">
    /// The file.
    /// </param>
    /// <returns>
    /// <see langword="true"/> for an archive.
    /// </returns>
    /// <exception cref="IOException">
    /// The file could not be read.
    /// </exception>
    public static bool IsArchive(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        using FileStream stream = FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Span<byte> start = stackalloc byte[7];
        return stream.ReadAtLeast(start, start.Length, throwOnEndOfStream: false) == start.Length && IsArchive(start);
    }

    /// <summary>
    /// Opens an LhA or LZX archive.
    /// </summary>
    /// <param name="archive">
    /// The archive. It is closed together with the result, and at once when it cannot be opened.
    /// </param>
    /// <param name="damage">
    /// What is wrong with the archive when only the files before a damaged place are there; empty otherwise.
    /// </param>
    /// <returns>
    /// The archive, with its files and folders as on a disk.
    /// </returns>
    /// <exception cref="InvalidDataException">
    /// It is not an archive, or damaged from the start.
    /// </exception>
    public static IFileSystemDriver OpenArchive(Stream archive, out string damage)
    {
        ArgumentNullException.ThrowIfNull(archive);
        Span<byte> start = stackalloc byte[3];
        AmigaArchiveDriver? driver = null;
        try
        {
            archive.Position = 0;
            int length = archive.ReadAtLeast(start, start.Length, throwOnEndOfStream: false);
            driver = IsLzx(start.Slice(0, length)) ? new LzxDriver() : new LhaDriver();
            driver.Mount(archive, readOnly: true);
            damage = DamageOf(driver);
            return driver;
        }
        catch (Exception)
        {
            driver?.Dispose();
            archive.Dispose();
            throw;
        }
    }

    // The label only says that there is damage. Which file it comes after stands in the facts about the archive.
    private static string DamageOf(AmigaArchiveDriver driver)
    {
        if (driver.VolumeLabel.Length == 0)
        {
            return string.Empty;
        }

        VolumeInfo? info = driver.GetVolumeInfo();
        for (int s = 0; info is not null && s < info.Sections.Count; s++)
        {
            for (int f = 0; f < info.Sections[s].Fields.Count; f++)
            {
                if (info.Sections[s].Fields[f].Label == "Damage")
                {
                    return info.Sections[s].Fields[f].Value;
                }
            }
        }

        return "the archive is damaged";
    }

    // What is missing from the list of a folder on a damaged disk, in one line; empty when the list is complete.
    internal static string DamageIn(IFileSystemDriver disk, string folder)
    {
        string[] damage = disk is IDirectoryDamageReport report ? report.GetDirectoryDamage(folder) : [];
        if (damage.Length == 0)
        {
            return string.Empty;
        }

        // A disk whose folders were written over can have dozens.
        const int Shown = 2;
        return "not every file of this folder is known, the disk is damaged: " + string.Join("; ", damage, 0, Math.Min(damage.Length, Shown))
            + (damage.Length > Shown ? "; and " + (damage.Length - Shown).ToString(System.Globalization.CultureInfo.InvariantCulture) + (damage.Length == Shown + 1 ? " more place" : " more places") : string.Empty);
    }

    // What is wrong with the contents of a file that can be read all the same, in one line; empty when nothing is known to be.
    internal static string DamageOfFile(IFileSystemDriver disk, string path)
    {
        string damage = disk is IFileDamageReport report ? report.GetFileDamage(path) : string.Empty;
        return damage.Length == 0 ? string.Empty : "the disk is damaged here: " + damage;
    }

    // A disk image that lies on a disk or in an archive as a file. Installed games keep their disks like this,
    // under names such as Disk.1, so the size decides: whole cylinders, as many as a floppy has.
    internal static bool HasFloppySize(int length)
        => length % CylinderSize == 0 && (length is >= 80 * CylinderSize and <= 84 * CylinderSize || length == AdfImage.HighDensitySize);

    /// <summary>
    /// Opens the file system of a floppy.
    /// </summary>
    /// <param name="image">
    /// The floppy image.
    /// </param>
    /// <param name="whyNot">
    /// Why it cannot be opened; empty when it can.
    /// </param>
    /// <returns>
    /// The disk, or <see langword="null"/> when it has no AmigaDOS file system. Many games use a format of
    /// their own; they have no files to check.
    /// </returns>
    public static IFileSystemDriver? OpenFloppy(AdfImage image, out string whyNot)
    {
        ArgumentNullException.ThrowIfNull(image);
        return OpenFloppy(WholeTracks(image).ToArray(), readOnly: true, out whyNot);
    }

    /// <summary>
    /// Opens a floppy with the blocks unscrambled that the Saddam virus has scrambled. The image is not changed.
    /// </summary>
    /// <param name="image">
    /// The floppy image.
    /// </param>
    /// <returns>
    /// The disk, or <see langword="null"/> when no block is scrambled.
    /// </returns>
    public static IFileSystemDriver? OpenUnscrambled(AdfImage image)
    {
        ArgumentNullException.ThrowIfNull(image);
        byte[]? copy = SaddamScrambling.Undo(WholeTracks(image));
        return copy is null ? null : OpenFloppy(copy, readOnly: true, out _);
    }

    // An image is whole tracks. Some have a few stray bytes after the last one, which belong to
    // no sector (one of 901,121 bytes was met), and RetroIO wants an exact floppy size.
    internal static ReadOnlySpan<byte> WholeTracks(AdfImage image)
    {
        int cylinder = image.Length < AdfImage.HighDensitySize ? CylinderSize : 2 * CylinderSize;
        return image.Data.Slice(0, image.Length - image.Length % cylinder);
    }

    // A change is made in the bytes that are given.
    internal static AmigaFloppyDriver? OpenFloppy(byte[] tracks, bool readOnly, out string whyNot)
    {
        AmigaFloppyDriver driver = new();
        try
        {
            driver.Mount(new MemoryStream(tracks, writable: !readOnly), readOnly);
            whyNot = string.Empty;
            return driver;
        }
        catch (InvalidDataException)
        {
            driver.Dispose();
            whyNot = "The disk has no AmigaDOS file system, so there are no files to check.";
            return null;
        }
    }

    /// <summary>
    /// Opens a hard disk image.
    /// </summary>
    /// <param name="path">
    /// The image file.
    /// </param>
    /// <returns>
    /// The disk, or <see langword="null"/> when the file is not an Amiga hard disk.
    /// </returns>
    /// <exception cref="IOException">
    /// The file could not be read.
    /// </exception>
    public static IFileSystemDriver? OpenHardDisk(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return OpenHardDisk(path, null);
    }

    // With a stream it is that one that is opened, to be changed.
    internal static AmigaHardDiskDriver? OpenHardDisk(string path, FileStream? change)
    {
        FileStream stream = change ?? FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        AmigaHardDiskDriver driver = new();
        try
        {
            driver.Mount(stream, readOnly: change is null);
            return driver;
        }
        catch (InvalidDataException)
        {
            driver.Dispose();
            stream.Dispose();
            return null;
        }
    }
}
