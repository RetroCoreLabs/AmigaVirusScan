//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;

namespace AmigaVirusScan.Core;

/// <summary>
/// Undoes what the Saddam virus does to the data blocks of a floppy.
/// </summary>
/// <remarks>
/// <para>
/// While the virus is in memory it scrambles data blocks of the Old File System and unscrambles them again when
/// a program reads them. On a computer without the virus the files are then unreadable.
/// </para>
/// <para>
/// A scrambled block starts with the letters <c>IRAK</c> instead of the block type 8. Every other long word is
/// combined by exclusive or with one key: the place of the block on the disk in bytes. The checksum of the
/// block is not redone, so after unscrambling it proves that the original is back, byte for byte.
/// Measured on the 115 scrambled files of nine infected floppies.
/// </para>
/// </remarks>
public static class SaddamScrambling
{
    private const int BlockSize = 512;

    // The first long word of a data block of the Old File System.
    private const uint DataBlockType = 8;

    /// <summary>
    /// Gives a copy of a floppy with its scrambled blocks unscrambled.
    /// </summary>
    /// <param name="disk">
    /// The whole floppy. It is not changed.
    /// </param>
    /// <returns>
    /// The copy; <see langword="null"/> when no block is scrambled. A block that starts with <c>IRAK</c> and
    /// whose checksum is wrong after unscrambling is left as it was.
    /// </returns>
    public static byte[]? Undo(ReadOnlySpan<byte> disk) => Undo(disk, out _);

    // Also counts the blocks that were put right.
    internal static byte[]? Undo(ReadOnlySpan<byte> disk, out int blocks)
    {
        blocks = 0;
        byte[]? copy = null;
        for (int at = 0; at + BlockSize <= disk.Length; at += BlockSize)
        {
            ReadOnlySpan<byte> block = disk.Slice(at, BlockSize);
            if (!block.StartsWith("IRAK"u8) || !IsRightAfterUndoing(block, (uint)at))
            {
                continue;
            }

            blocks++;
            copy ??= disk.ToArray();
            Span<byte> restored = copy.AsSpan(at, BlockSize);
            BinaryPrimitives.WriteUInt32BigEndian(restored, DataBlockType);
            for (int i = 4; i < BlockSize; i += 4)
            {
                BinaryPrimitives.WriteUInt32BigEndian(restored.Slice(i), BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i)) ^ (uint)at);
            }
        }

        return copy;
    }

    // The long words of a block with a right checksum add up to zero.
    private static bool IsRightAfterUndoing(ReadOnlySpan<byte> block, uint key)
    {
        uint sum = DataBlockType;
        for (int i = 4; i < BlockSize; i += 4)
        {
            sum += BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i)) ^ key;
        }

        return sum == 0;
    }
}
