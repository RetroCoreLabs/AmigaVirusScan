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
    /// Makes a packed floppy (.dms) whose cylinders are stored, not packed.
    /// </summary>
    /// <param name="floppy">
    /// The whole floppy.
    /// </param>
    /// <param name="first">
    /// The first cylinder to put in.
    /// </param>
    /// <param name="count">
    /// How many cylinders to put in.
    /// </param>
    /// <returns>
    /// The file.
    /// </returns>
    public static byte[] MakeDms(byte[] floppy, int first = 0, int count = 80)
    {
        const int Cylinder = 2 * 11 * 512;
        using MemoryStream file = new MemoryStream();
        byte[] start = new byte[56];
        "DMS!"u8.CopyTo(start);
        BinaryPrimitives.WriteUInt16BigEndian(start.AsSpan(54), Crc16(start.AsSpan(4, 50).ToArray()));
        file.Write(start);
        for (int i = first; i < first + count; i++)
        {
            // The number, three lengths, no flags, method 0, the sum, and the checksums of the contents and of this header.
            byte[] content = floppy.AsSpan(i * Cylinder, Cylinder).ToArray();
            byte[] header = new byte[20];
            "TR"u8.CopyTo(header);
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), (ushort)i);
            for (int at = 6; at <= 10; at += 2)
            {
                BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(at), Cylinder);
            }

            ushort sum = 0;
            for (int b = 0; b < content.Length; b++)
            {
                sum += content[b];
            }

            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(14), sum);
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(16), Crc16(content));
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(18), Crc16(header.AsSpan(0, 18).ToArray()));
            file.Write(header);
            file.Write(content);
        }

        return file.ToArray();
    }

    /// <summary>
    /// Makes a file as PowerPacker does, without finding anything that is there twice.
    /// </summary>
    /// <param name="content">
    /// The contents.
    /// </param>
    /// <returns>
    /// The packed file. It is a little longer than the contents.
    /// </returns>
    public static byte[] MakePowerPacked(byte[] content)
    {
        // The unpacker reads the bits from the end of the file, and makes the contents from their end too.
        StringBuilder bits = new StringBuilder("0");
        int count = content.Length - 1;
        for (; count >= 3; count -= 3)
        {
            bits.Append("11");
        }

        bits.Append(Convert.ToString(count, 2).PadLeft(2, '0'));
        for (int i = content.Length - 1; i >= 0; i--)
        {
            bits.Append(Convert.ToString(content[i], 2).PadLeft(8, '0'));
        }

        int skip = (32 - bits.Length % 32) % 32;
        bits.Insert(0, "0", skip);
        byte[] file = new byte[12 + bits.Length / 8];
        "PP20"u8.CopyTo(file);
        BinaryPrimitives.WriteUInt32BigEndian(file.AsSpan(4), 0x09090909);
        for (int i = 0; i < bits.Length; i++)
        {
            int place = bits.Length - 1 - i;
            file[8 + place / 8] |= (byte)(bits[i] == '1' ? 0x80 >> (place % 8) : 0);
        }

        BinaryPrimitives.WriteUInt32BigEndian(file.AsSpan(file.Length - 4), (uint)content.Length << 8 | (uint)skip);
        return file;
    }

    /// <summary>
    /// Makes a file as Rob Northen's program does with its method 2, without finding anything that is there twice.
    /// </summary>
    /// <param name="content">
    /// The contents.
    /// </param>
    /// <returns>
    /// The packed file. It is a little longer than the contents.
    /// </returns>
    public static byte[] MakeRobNorthenPacked(byte[] content)
    {
        // Two bits that are not used. A 0 before each byte. Then 1111, a zero byte and a 0 for the end.
        string bits = "00" + new string('0', content.Length) + "1111" + "0";
        using MemoryStream packed = new MemoryStream();
        for (int i = 0; i < bits.Length; i++)
        {
            // Eight bits go in a byte of their own. What belongs to a bit comes behind the byte it is in.
            if (i % 8 == 0)
            {
                packed.WriteByte(Convert.ToByte(bits.Substring(i, Math.Min(8, bits.Length - i)).PadRight(8, '0'), 2));
            }

            if (i >= 2 && i < 2 + content.Length)
            {
                packed.WriteByte(content[i - 2]);
            }
            else if (i == bits.Length - 2)
            {
                packed.WriteByte(0);
            }
        }

        byte[] file = new byte[18 + packed.Length];
        "RNC\x02"u8.CopyTo(file);
        packed.ToArray().CopyTo(file.AsSpan(18));
        BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(4), content.Length);
        BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(8), file.Length - 18);
        BinaryPrimitives.WriteUInt16BigEndian(file.AsSpan(12), Crc16(content));
        BinaryPrimitives.WriteUInt16BigEndian(file.AsSpan(14), Crc16(file.AsSpan(18).ToArray()));
        file[17] = 1;
        return file;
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
