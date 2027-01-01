//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace AmigaVirusScan.TestFiles;

/// <summary>
/// Makes LhA and LZX archives for the tests. The files in them are stored, not packed: unpacking is tested in RetroIO,
/// where the readers are.
/// </summary>
internal static class TestArchive
{
    /// <summary>
    /// Makes an LhA archive.
    /// </summary>
    /// <param name="files">
    /// The files, each with its path and without a slash in front, such as <c>Game/Disk.1</c>.
    /// </param>
    /// <returns>
    /// The archive.
    /// </returns>
    public static byte[] Make(params (string Path, byte[] Content)[] files)
    {
        using MemoryStream archive = new MemoryStream();
        for (int i = 0; i < files.Length; i++)
        {
            byte[] name = Encoding.Latin1.GetBytes(files[i].Path);
            byte[] content = files[i].Content;

            // A level 0 header: its length and sum, the method, both sizes, the time, the attribute, the level, the
            // name, and the checksum of the content.
            byte[] header = new byte[24 + name.Length];
            header[0] = (byte)(header.Length - 2);
            "-lh0-"u8.CopyTo(header.AsSpan(2));
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(7), content.Length);
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(11), content.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(15), (1993 - 1980) << 25 | 5 << 21 | 7 << 16);
            header[21] = (byte)name.Length;
            name.CopyTo(header, 22);
            BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(22 + name.Length), Crc16(content));
            for (int at = 2; at < header.Length; at++)
            {
                header[1] += header[at];
            }

            archive.Write(header);
            archive.Write(content);
        }

        archive.WriteByte(0);
        return archive.ToArray();
    }

    /// <summary>
    /// Makes an LZX archive.
    /// </summary>
    /// <param name="files">
    /// The files, as for <see cref="Make"/>.
    /// </param>
    /// <returns>
    /// The archive.
    /// </returns>
    public static byte[] MakeLzx(params (string Path, byte[] Content)[] files)
    {
        using MemoryStream archive = new MemoryStream();
        archive.Write([(byte)'L', (byte)'Z', (byte)'X', 0, 12, 0, 10, 4, 0, 0]);
        for (int i = 0; i < files.Length; i++)
        {
            byte[] name = Encoding.Latin1.GetBytes(files[i].Path);
            byte[] content = files[i].Content;

            // The header: protection, both sizes, the machine, the method (0: stored), the time, the checksums of the
            // content and of the header itself, and the name.
            byte[] header = new byte[31 + name.Length];
            header[0] = 0x0F;
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(2), content.Length);
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(6), content.Length);
            header[10] = 10;
            header[15] = 10;
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(18), 7u << 27 | 4 << 23 | 23 << 17);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(22), Crc32(content));
            header[30] = (byte)name.Length;
            name.CopyTo(header, 31);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(26), Crc32(header));
            archive.Write(header);
            archive.Write(content);
        }

        return archive.ToArray();
    }

    private static uint Crc32(ReadOnlySpan<byte> content)
    {
        uint crc = uint.MaxValue;
        for (int i = 0; i < content.Length; i++)
        {
            crc ^= content[i];
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
            }
        }

        return ~crc;
    }

    // CRC-16 with the polynomial A001, as LhA uses it.
    private static ushort Crc16(ReadOnlySpan<byte> content)
    {
        int crc = 0;
        for (int i = 0; i < content.Length; i++)
        {
            crc ^= content[i];
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xA001 : crc >> 1;
            }
        }

        return (ushort)crc;
    }
}
