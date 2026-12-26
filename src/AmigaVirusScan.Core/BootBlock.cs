//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Buffers.Binary;

namespace AmigaVirusScan.Core;

/// <summary>
/// The layout and the checksum of an Amiga floppy boot block.
/// </summary>
/// <remarks>
/// <para>
/// The boot block is the first two 512-byte sectors of the disk, 1024 bytes in all. Every number
/// in it is big-endian (the 68000's byte order). The layout is:
/// </para>
/// What is at each offset:
///  - 0..2: The letters <c>DOS</c> on an AmigaDOS disk.
///  - 3: File system flags: bit 0 = Fast File System, bit 1 = international character handling, bit 2 =
///    directory cache.
///  - 4..7: Checksum over the whole 1024 bytes.
///  - 8..11: Block number of the root block (880 on a floppy).
///  - 12..1023: 68000 machine code. The Kickstart ROM jumps to offset 12.
/// <para>
/// The Kickstart ROM runs the code ONLY when the first four bytes mark an AmigaDOS disk and the
/// checksum is right. That is why a boot block virus must keep the checksum right, and why a boot
/// block with a wrong checksum cannot be an active virus.
/// </para>
/// <para>
/// Sources: "Amiga Floppy Boot Process and Physical Layout" on wiki.amigaos.net (execution starts
/// at offset 12; the sum with carry wrap-around must come to $FFFFFFFF), and the checksum code in
/// WinUAE's disk.cpp, which computes it the same way.
/// </para>
/// </remarks>
public static class BootBlock
{
    /// <summary>
    /// Size of a boot block in bytes: two 512-byte sectors.
    /// </summary>
    public const int Size = 1024;

    /// <summary>
    /// Size of one disk block (sector) in bytes.
    /// </summary>
    public const int SectorSize = 512;

    /// <summary>
    /// Offset of the file system flags byte (the byte after <c>DOS</c>).
    /// </summary>
    public const int FlagsOffset = 3;

    /// <summary>
    /// Offset of the 32-bit checksum.
    /// </summary>
    public const int ChecksumOffset = 4;

    /// <summary>
    /// Offset of the 32-bit root block number.
    /// </summary>
    public const int RootBlockOffset = 8;

    /// <summary>
    /// Offset of the first byte of boot code. The Kickstart ROM jumps here.
    /// </summary>
    public const int CodeOffset = 12;

    /// <summary>
    /// Adds up all 256 big-endian 32-bit words of a boot block the way the Kickstart ROM does:
    /// whenever an addition overflows 32 bits, the carry is added back in as 1.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <param name="skipChecksumField">
    /// <see langword="true"/> to leave the checksum field (offset 4) out of the sum, which is what
    /// is needed to work out a new checksum; <see langword="false"/> to add everything, which is
    /// what the ROM does when it checks a disk.
    /// </param>
    /// <returns>
    /// The wrap-around sum.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="block"/> is not exactly 1024 bytes.
    /// </exception>
    public static uint Sum(ReadOnlySpan<byte> block, bool skipChecksumField)
    {
        if (block.Length != Size)
        {
            throw new ArgumentException("A boot block is exactly 1024 bytes.", nameof(block));
        }

        uint sum = 0;
        for (int offset = 0; offset < Size; offset += 4)
        {
            if (skipChecksumField && offset == ChecksumOffset)
            {
                continue;
            }

            uint word = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(offset, 4));
            uint next = sum + word;

            // End-around carry: the 68000 code does "add.l (a0)+,d0" and then adds 1 when the
            // carry flag is set. In C# an unsigned sum that came out smaller than it went in has
            // overflowed.
            if (next < sum)
            {
                next++;
            }

            sum = next;
        }

        return sum;
    }

    /// <summary>
    /// Works out the checksum that makes a boot block valid: the complement of the wrap-around sum
    /// of everything except the checksum field itself.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// The value that belongs at offset 4.
    /// </returns>
    public static uint ComputeChecksum(ReadOnlySpan<byte> block) => ~Sum(block, skipChecksumField: true);

    /// <summary>
    /// Reads the checksum stored at offset 4.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// The stored checksum.
    /// </returns>
    public static uint ReadStoredChecksum(ReadOnlySpan<byte> block) =>
        BinaryPrimitives.ReadUInt32BigEndian(block.Slice(ChecksumOffset, 4));

    /// <summary>
    /// Tells whether the Kickstart ROM would accept the checksum: the wrap-around sum of ALL 256
    /// words, the checksum field included, must be $FFFFFFFF.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when the checksum is right.
    /// </returns>
    public static bool HasValidChecksum(ReadOnlySpan<byte> block) =>
        Sum(block, skipChecksumField: false) == 0xFFFFFFFFu;

    /// <summary>
    /// Works out the checksum and stores it at offset 4.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block; bytes 4..7 are overwritten.
    /// </param>
    public static void WriteChecksum(Span<byte> block) =>
        BinaryPrimitives.WriteUInt32BigEndian(block.Slice(ChecksumOffset, 4), ComputeChecksum(block));

    /// <summary>
    /// Tells whether the block starts with the letters <c>DOS</c>.
    /// </summary>
    /// <param name="block">
    /// The boot block.
    /// </param>
    /// <returns>
    /// <see langword="true"/> for an AmigaDOS disk.
    /// </returns>
    public static bool HasDosSignature(ReadOnlySpan<byte> block) =>
        block.Length >= 4 && block[0] == (byte)'D' && block[1] == (byte)'O' && block[2] == (byte)'S';

    /// <summary>
    /// Tells whether the Kickstart ROM would run the code in this boot block: an AmigaDOS
    /// signature and a right checksum.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when the disk boots.
    /// </returns>
    public static bool IsBootable(ReadOnlySpan<byte> block) => HasDosSignature(block) && HasValidChecksum(block);

    /// <summary>
    /// Tells whether every byte from offset 12 to the end is zero (no boot code at all).
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when there is no code.
    /// </returns>
    public static bool IsCodeEmpty(ReadOnlySpan<byte> block) => block.Slice(CodeOffset).IndexOfAnyExcept((byte)0) < 0;

    /// <summary>
    /// Tells whether every byte of the block is zero.
    /// </summary>
    /// <param name="block">
    /// The boot block.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when the whole block is zero.
    /// </returns>
    public static bool IsAllZero(ReadOnlySpan<byte> block) => block.IndexOfAnyExcept((byte)0) < 0;

    /// <summary>
    /// Describes the first four bytes in words: the file system for an AmigaDOS disk, or the raw
    /// bytes for anything else.
    /// </summary>
    /// <param name="block">
    /// The boot block.
    /// </param>
    /// <returns>
    /// A short description such as <c>DOS\0 (Old File System)</c>.
    /// </returns>
    public static string DescribeDiskType(ReadOnlySpan<byte> block)
    {
        if (!HasDosSignature(block))
        {
            if (IsAllZero(block.Slice(0, 4)))
            {
                return "none (first four bytes are zero)";
            }

            if (block[0] == (byte)'K' && block[1] == (byte)'I' && block[2] == (byte)'C' && block[3] == (byte)'K')
            {
                return "KICK (a Kickstart disk for the Amiga 1000 or 3000)";
            }

            return "not AmigaDOS (" + HexText.Bytes(block.Slice(0, 4)) + ")";
        }

        byte flags = block[FlagsOffset];

        // The six flag combinations AmigaDOS itself writes on floppies. They are the same six
        // that the standard boot blocks of Amiga Bootblock Reader carry in byte 3.
        string name = flags switch
        {
            0 => "Old File System",
            1 => "Fast File System",
            2 => "Old File System, international",
            3 => "Fast File System, international",
            4 => "Old File System, directory cache",
            5 => "Fast File System, directory cache",
            _ => "flags byte $" + flags.ToString("X2", System.Globalization.CultureInfo.InvariantCulture),
        };

        return "DOS\\" + flags.ToString(System.Globalization.CultureInfo.InvariantCulture) + " (" + name + ")";
    }
}
