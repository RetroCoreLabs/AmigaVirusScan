//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using RetroIO.Storage.Core;
using RetroIO.Storage.Local.Drivers;

namespace AmigaVirusScan.Core;

/// <summary>
/// Opens Amiga disk images with RetroIO, always for reading only.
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
