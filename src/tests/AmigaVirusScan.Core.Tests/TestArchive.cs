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
/// Makes LhA archives for the tests. The files in them are stored, not packed (method lh0): unpacking is tested in
/// RetroIO, where the reader is.
/// </summary>
internal static class TestArchive
{
    /// <summary>
    /// Makes an archive.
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
