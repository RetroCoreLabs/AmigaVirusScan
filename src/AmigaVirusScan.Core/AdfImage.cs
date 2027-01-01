//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.IO.Compression;
using RetroIO.Storage.Formats.Images;

namespace AmigaVirusScan.Core;

/// <summary>
/// How a disk image is stored in its file.
/// </summary>
public enum AdfContainer
{
    /// <summary>
    /// A plain ADF: the disk's sectors one after another, nothing else.
    /// </summary>
    Plain = 0,

    /// <summary>
    /// A gzip-compressed ADF (usually named .adz or .adf.gz).
    /// </summary>
    Gzip,

    /// <summary>
    /// An extended ADF, for copy-protected disks: a table of tracks, some as raw bits. It is read, never changed.
    /// </summary>
    Extended,

    /// <summary>
    /// A floppy packed by the Disk Masher System (.dms). It is read, never changed.
    /// </summary>
    Dms,
}

/// <summary>
/// Which kind of floppy an image holds, judged by its size.
/// </summary>
public enum AdfDiskKind
{
    /// <summary>
    /// A size that is neither of the two standard floppies.
    /// </summary>
    NonStandard = 0,

    /// <summary>
    /// Double density: 80 cylinders x 2 sides x 11 sectors x 512 bytes = 901,120 bytes.
    /// </summary>
    DoubleDensity,

    /// <summary>
    /// High density: 80 cylinders x 2 sides x 22 sectors x 512 bytes = 1,802,240 bytes.
    /// </summary>
    HighDensity,
}

/// <summary>
/// Thrown when a file is not a disk image this tool can read.
/// </summary>
public sealed class AdfFormatException : Exception
{
    /// <summary>
    /// Creates the exception with a message that says what is wrong with the file.
    /// </summary>
    /// <param name="message">
    /// What is wrong, in words for the user.
    /// </param>
    public AdfFormatException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// An Amiga floppy image (ADF) loaded into memory.
/// </summary>
/// <remarks>
/// A plain ADF is nothing but the sectors of the disk in order: sector 0 first, 512 bytes each. So
/// the boot block is simply the first 1024 bytes of the file. Files with the common misspelt
/// extension ".afd" are the same thing; the extension is never used to decide what a file is.
/// </remarks>
public sealed class AdfImage
{
    /// <summary>
    /// Size in bytes of a double density floppy image.
    /// </summary>
    public const int DoubleDensitySize = 901_120;

    /// <summary>
    /// Size in bytes of a high density floppy image.
    /// </summary>
    public const int HighDensitySize = 1_802_240;

    /// <summary>
    /// The largest file this tool reads as a floppy image. Twice a high density disk is far more
    /// than any floppy, and the limit stops a mistaken multi-gigabyte file being loaded whole.
    /// </summary>
    private const int LargestImageSize = 2 * HighDensitySize;

    private readonly byte[] _data;

    private AdfImage(string path, byte[] data, AdfContainer container, int tracksInOwnFormat, string missing)
    {
        Missing = missing;
        TracksInOwnFormat = tracksInOwnFormat;
        Path = path;
        _data = data;
        Container = container;
        Kind = data.Length switch
        {
            DoubleDensitySize => AdfDiskKind.DoubleDensity,
            HighDensitySize => AdfDiskKind.HighDensity,
            _ => AdfDiskKind.NonStandard,
        };
    }

    /// <summary>
    /// The file the image was loaded from.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// How the image is stored in the file.
    /// </summary>
    public AdfContainer Container { get; }

    /// <summary>
    /// How many tracks of an extended ADF are in a format of the game's own. They read as zeros here. 0 for every
    /// other image.
    /// </summary>
    public int TracksInOwnFormat { get; }

    /// <summary>
    /// What of the floppy could not be read from a packed .dms file, in one line; those places are zeros here. Empty
    /// when the whole floppy is there, and for every other image.
    /// </summary>
    public string Missing { get; }

    /// <summary>
    /// Which kind of floppy the image holds.
    /// </summary>
    public AdfDiskKind Kind { get; }

    /// <summary>
    /// Size of the disk image in bytes (after unpacking, for a compressed file).
    /// </summary>
    public int Length => _data.Length;

    /// <summary>
    /// Number of whole 512-byte blocks in the image.
    /// </summary>
    public int BlockCount => _data.Length / BootBlock.SectorSize;

    /// <summary>
    /// The whole disk image.
    /// </summary>
    public ReadOnlySpan<byte> Data => _data;

    /// <summary>
    /// The boot block: the first 1024 bytes.
    /// </summary>
    public ReadOnlySpan<byte> BootBlockBytes => _data.AsSpan(0, BootBlock.Size);

    /// <summary>
    /// Loads a disk image from a file.
    /// </summary>
    /// <param name="path">
    /// The image file: a plain ADF, a gzip-compressed one, or a packed one (.dms).
    /// </param>
    /// <returns>
    /// The loaded image.
    /// </returns>
    /// <exception cref="AdfFormatException">
    /// The file is too small, too large, or an extended ADF without a readable first track.
    /// </exception>
    /// <exception cref="IOException">
    /// The file could not be read.
    /// </exception>
    public static AdfImage Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        // Before the size is looked at: an archive is not "too large for a floppy", it is something else.
        using (FileStream stream = FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Span<byte> start = stackalloc byte[7];
            RefuseArchive(start[..stream.ReadAtLeast(start, start.Length, throwOnEndOfStream: false)]);
        }

        long fileSize = new FileInfo(path).Length;
        if (fileSize > LargestImageSize)
        {
            throw new AdfFormatException(
                $"The file is {fileSize:N0} bytes, far larger than a floppy image ({HighDensitySize:N0} bytes at most). It is not a floppy ADF.");
        }

        byte[] raw = FileOpener.ReadAllBytes(path);
        return FromBytes(path, raw);
    }

    /// <summary>
    /// Builds an image from bytes already in memory (the content of an image file).
    /// </summary>
    /// <param name="path">
    /// The name to report for the image.
    /// </param>
    /// <param name="fileContent">
    /// The bytes of the file, compressed or not.
    /// </param>
    /// <returns>
    /// The image.
    /// </returns>
    /// <exception cref="AdfFormatException">
    /// The content is too small, too large, or an extended ADF without a readable first track.
    /// </exception>
    public static AdfImage FromBytes(string path, byte[] fileContent)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(fileContent);

        RefuseArchive(fileContent);
        AdfContainer container = AdfContainer.Plain;
        byte[] data = fileContent;

        // A gzip file starts with the two bytes 1F 8B (RFC 1952). No ADF can start that way and
        // be an AmigaDOS disk, so the test is safe to make on content alone.
        if (fileContent.Length >= 2 && fileContent[0] == 0x1F && fileContent[1] == 0x8B)
        {
            data = Unpack(fileContent);
            container = AdfContainer.Gzip;
        }

        string missing = string.Empty;
        if (data.AsSpan().StartsWith("DMS!"u8))
        {
            data = UnpackDms(data, out missing);
            container = AdfContainer.Dms;
        }

        // An "extended ADF" (made by UAE for copy-protected disks) starts with the text UAE--ADF
        // or UAE-1ADF and then holds a track table and raw track data, not plain sectors. Its
        // first 1024 bytes are NOT the boot block, so treating it as a plain ADF would both
        // misreport it and destroy it on repair. The sectors are taken out of the tracks instead.
        int tracksInOwnFormat = 0;
        if (ExtendedAdf.Is(data))
        {
            data = ExtendedAdf.ReadSectors(data, out tracksInOwnFormat);
            container = AdfContainer.Extended;
        }

        if (data.Length < BootBlock.Size)
        {
            throw new AdfFormatException(
                $"The file holds {data.Length:N0} bytes. A disk image needs at least the 1,024 bytes of the boot block.");
        }

        return new AdfImage(path, data, container, tracksInOwnFormat, missing);
    }

    // An archive is not a disk. Taken for one, its first 1024 bytes would be judged as a boot block, and a repair
    // would write over them.
    private static void RefuseArchive(ReadOnlySpan<byte> start)
    {
        if (AmigaDisk.IsArchive(start))
        {
            throw new AdfFormatException("This is an archive and not a disk image. The files in it can be checked, but it has no boot block.");
        }
    }

    /// <summary>
    /// Says why an image stored in this way is not changed.
    /// </summary>
    /// <param name="container">
    /// How the image is stored.
    /// </param>
    /// <returns>
    /// The reason; empty for a plain ADF, which can be changed.
    /// </returns>
    public static string WhyNotChanged(AdfContainer container) => container switch
    {
        AdfContainer.Plain => string.Empty,
        AdfContainer.Gzip => "The image is gzip-compressed. Unpack it to a plain .adf file first; only plain ADF files are changed.",
        AdfContainer.Dms => "The image is a packed floppy (.dms). Unpack it to a plain .adf file first; only plain ADF files are changed.",
        _ => "The image is an extended ADF, the format for copy-protected disks. It is checked but never changed; only plain ADF files are.",
    };

    /// <summary>
    /// Returns one 512-byte block of the image.
    /// </summary>
    /// <param name="blockNumber">
    /// The block number, counted from 0.
    /// </param>
    /// <returns>
    /// The 512 bytes of that block.
    /// </returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The image has no such block.
    /// </exception>
    public ReadOnlySpan<byte> GetBlock(int blockNumber)
    {
        if (blockNumber < 0 || blockNumber >= BlockCount)
        {
            throw new ArgumentOutOfRangeException(nameof(blockNumber), blockNumber, "The image has no such block.");
        }

        return _data.AsSpan(blockNumber * BootBlock.SectorSize, BootBlock.SectorSize);
    }

    /// <summary>
    /// Writes a new boot block into the image FILE (only its first 1024 bytes change) and into the
    /// copy in memory.
    /// </summary>
    /// <param name="newBootBlock">
    /// The 1024 bytes to write.
    /// </param>
    /// <exception cref="ArgumentException">
    /// <paramref name="newBootBlock"/> is not 1024 bytes.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// The image is compressed; only plain ADF files are changed.
    /// </exception>
    /// <exception cref="IOException">
    /// The file could not be written, or reading it back gave different bytes.
    /// </exception>
    public void WriteBootBlock(ReadOnlySpan<byte> newBootBlock)
    {
        if (newBootBlock.Length != BootBlock.Size)
        {
            throw new ArgumentException("A boot block is exactly 1024 bytes.", nameof(newBootBlock));
        }

        if (Container != AdfContainer.Plain)
        {
            throw new NotSupportedException(WhyNotChanged(Container));
        }

        using (FileStream stream = FileOpener.Open(Path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            // The file must still be the one that was loaded. If its size changed since, somebody
            // else has written to it and the bytes in memory no longer describe it.
            if (stream.Length != _data.Length)
            {
                throw new IOException(
                    $"The file changed size since it was read ({_data.Length:N0} bytes then, {stream.Length:N0} now). Nothing was written.");
            }

            stream.Position = 0;
            stream.Write(newBootBlock);
            stream.Flush(flushToDisk: true);

            // Read the 1024 bytes back and compare. A write that the disk did not take must not
            // be reported as a repair.
            Span<byte> readBack = stackalloc byte[BootBlock.Size];
            stream.Position = 0;
            stream.ReadExactly(readBack);
            if (!readBack.SequenceEqual(newBootBlock))
            {
                throw new IOException("The boot block read back from the file differs from what was written.");
            }
        }

        newBootBlock.CopyTo(_data.AsSpan(0, BootBlock.Size));
    }

    // A floppy that is not whole is still worth a look: the boot block is in the first cylinder.
    private static byte[] UnpackDms(byte[] packed, out string missing)
    {
        DmsImage floppy;
        try
        {
            floppy = DmsImage.Unpack(packed);
        }
        catch (InvalidDataException error)
        {
            throw new AdfFormatException(error.Message + ".");
        }

        string[] damage = floppy.Damage;
        missing = damage.Length == 0 ? string.Empty : damage[0]
            + (damage.Length == 1 ? "." : " (and " + (damage.Length - 1).ToString(System.Globalization.CultureInfo.InvariantCulture) + " more).");
        return floppy.HasCylinder(0) ? floppy.Sectors
            : throw new AdfFormatException("This .dms file does not hold the start of the floppy, so there is no boot block to check. " + missing);
    }

    /// <summary>
    /// Unpacks gzip content, stopping with an error when it grows past any floppy size.
    /// </summary>
    private static byte[] Unpack(byte[] compressed)
    {
        using MemoryStream input = new(compressed, writable: false);
        using GZipStream gzip = new(input, CompressionMode.Decompress);
        using MemoryStream output = new(DoubleDensitySize);

        byte[] buffer = new byte[64 * 1024];
        while (true)
        {
            int read;
            try
            {
                read = gzip.Read(buffer, 0, buffer.Length);
            }
            catch (InvalidDataException error)
            {
                throw new AdfFormatException("The file starts like a gzip file but cannot be unpacked: " + error.Message);
            }

            if (read == 0)
            {
                break;
            }

            output.Write(buffer, 0, read);
            if (output.Length > LargestImageSize)
            {
                throw new AdfFormatException(
                    $"The compressed file unpacks to more than {LargestImageSize:N0} bytes. It is not a floppy ADF.");
            }
        }

        return output.ToArray();
    }
}
