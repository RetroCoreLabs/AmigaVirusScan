//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Images;

namespace AmigaVirusScan.Core;

/// <summary>
/// Gets the sectors out of an extended ADF, the image format for copy-protected disks.
/// </summary>
/// <remarks>
/// <para>
/// A plain ADF holds only sectors, so it cannot hold a track a game wrote in a format of its own. An extended ADF
/// has a table of tracks. Each track is either eleven plain sectors or the raw bits as they lie on the disk.
/// </para>
/// Two forms exist, both defined by WinUAE (<c>disk.cpp</c>):
///  - <c>UAE--ADF</c>: 160 entries of two words, the sync word and the length in bytes. Sync word 0 means plain
///    sectors. Otherwise it is raw bits, and the sync word itself comes before them.
///  - <c>UAE-1ADF</c>: a reserved word, the number of tracks, then twelve bytes for each track: a word whose low
///    byte is 0 for plain sectors and 1 for raw bits, the room in bytes, and the length in bits.
/// The tracks follow the table in order. Raw bits are decoded by RetroIO.
/// </remarks>
internal static class ExtendedAdf
{
    private const int OldTracks = 160;
    private const int OldEntry = 4;
    private const int NewHeader = 12;
    private const int NewEntry = 12;

    // The most tracks a drive can step to: 84 cylinders with two sides.
    private const int MostTracks = 168;

    /// <summary>
    /// Tells whether the content of a file is an extended ADF.
    /// </summary>
    /// <param name="content">
    /// The content of the file.
    /// </param>
    /// <returns>
    /// <see langword="true"/> for either form.
    /// </returns>
    internal static bool Is(ReadOnlySpan<byte> content) => content.StartsWith("UAE--ADF"u8) || content.StartsWith("UAE-1ADF"u8);

    /// <summary>
    /// Gets the sectors of every track that is in the Amiga's normal format.
    /// </summary>
    /// <param name="content">
    /// The content of the file.
    /// </param>
    /// <param name="ownFormat">
    /// How many tracks are not in the normal format. Their sectors are zeros in the result.
    /// </param>
    /// <returns>
    /// The disk as plain sectors.
    /// </returns>
    /// <exception cref="AdfFormatException">
    /// The first track cannot be read, so there is no boot block.
    /// </exception>
    internal static byte[] ReadSectors(ReadOnlySpan<byte> content, out int ownFormat)
    {
        bool old = content.StartsWith("UAE--ADF"u8);
        int tracks = old ? OldTracks : content.Length < NewHeader ? 0 : BinaryPrimitives.ReadUInt16BigEndian(content.Slice(10));
        int table = old ? 8 : NewHeader;
        int entry = old ? OldEntry : NewEntry;
        int at = table + tracks * entry;
        if (tracks == 0 || tracks > MostTracks || at > content.Length)
        {
            throw new AdfFormatException("This is an extended ADF, but its table of tracks is damaged.");
        }

        ownFormat = 0;
        byte[]? disk = null;
        int trackSize = 0;
        for (int i = 0; i < tracks; i++)
        {
            Entry track = old ? ReadOld(content.Slice(table + i * entry)) : ReadNew(content.Slice(table + i * entry));

            // One of the images met ends a few bytes before the end of its last track.
            ReadOnlySpan<byte> data = content.Slice(Math.Min(at, content.Length));
            data = data.Slice(0, (int)Math.Min((uint)data.Length, track.Length));
            at = (int)Math.Min(at + (long)track.Length, content.Length);

            if (disk is null)
            {
                trackSize = TrackSizeOf(track, data);
                disk = new byte[tracks * trackSize];
            }

            if (!TryRead(track, data, i, disk.AsSpan(i * trackSize, trackSize)))
            {
                if (i == 0)
                {
                    throw new AdfFormatException(
                        "This is an extended ADF, an image of a copy-protected disk. Its first track is not in the Amiga's normal format, so it has no boot block that can be checked.");
                }

                disk.AsSpan(i * trackSize, trackSize).Clear();
                ownFormat++;
            }
        }

        return disk!;
    }

    private static Entry ReadOld(ReadOnlySpan<byte> entry)
    {
        ushort sync = BinaryPrimitives.ReadUInt16BigEndian(entry);
        uint length = BinaryPrimitives.ReadUInt16BigEndian(entry.Slice(2));
        return new Entry(sync == 0, sync, length, length * 8);
    }

    private static Entry ReadNew(ReadOnlySpan<byte> entry) => new(
        entry[3] == 0,
        0,
        BinaryPrimitives.ReadUInt32BigEndian(entry.Slice(4)),
        BinaryPrimitives.ReadUInt32BigEndian(entry.Slice(8)));

    // A high density track is twice as long as a double density one. 20,000 bytes lies between the two (WinUAE uses it too).
    private static int TrackSizeOf(Entry track, ReadOnlySpan<byte> data)
    {
        bool high = track.IsPlain
            ? data.Length >= AmigaTrackCoder.HighDensitySectors * AmigaTrackCoder.SectorSize
            : data.Length > 20_000;
        return (high ? AmigaTrackCoder.HighDensitySectors : AmigaTrackCoder.DoubleDensitySectors) * AmigaTrackCoder.SectorSize;
    }

    private static bool TryRead(Entry track, ReadOnlySpan<byte> data, int number, Span<byte> sectors)
    {
        if (track.IsPlain)
        {
            if (data.Length < sectors.Length)
            {
                return false;
            }

            data.Slice(0, sectors.Length).CopyTo(sectors);
            return true;
        }

        int before = track.Sync == 0 ? 0 : 2;
        byte[] bits = new byte[before + data.Length];
        if (before > 0)
        {
            BinaryPrimitives.WriteUInt16BigEndian(bits, track.Sync);
        }

        data.CopyTo(bits.AsSpan(before));
        int count = (int)Math.Min(before * 8 + (long)track.Bits, bits.Length * 8L);
        return count > 0 && AmigaTrackCoder.TryDecode(new FloppyTrack(bits, count), number, sectors);
    }

    // One line of the table. Sync is 0 when no word is left out before the bits.
    private readonly record struct Entry(bool IsPlain, ushort Sync, uint Length, uint Bits);
}
