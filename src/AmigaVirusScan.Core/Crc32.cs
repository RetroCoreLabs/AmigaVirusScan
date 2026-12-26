//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;

namespace AmigaVirusScan.Core;

/// <summary>
/// The common CRC-32 (the one used by zip, gzip and PNG: polynomial $EDB88320 bit-reversed,
/// start value and final XOR $FFFFFFFF).
/// </summary>
/// <remarks>
/// The boot block database stores this CRC for each known boot block, so the scanner must compute
/// exactly the same one. The check value: the CRC of the nine ASCII characters "123456789" is
/// $CBF43926 (a unit test holds that).
/// </remarks>
public static class Crc32
{
    /// <summary>
    /// The 256-entry lookup table, one entry per possible byte value.
    /// </summary>
    private static readonly uint[] s_table = BuildTable();

    /// <summary>
    /// Computes the CRC-32 of a run of bytes.
    /// </summary>
    /// <param name="data">
    /// The bytes.
    /// </param>
    /// <returns>
    /// The CRC-32.
    /// </returns>
    public static uint Compute(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < data.Length; i++)
        {
            crc = s_table[(byte)(crc ^ data[i])] ^ (crc >> 8);
        }

        return ~crc;
    }

    /// <summary>
    /// Builds the lookup table by running each byte value through eight shift steps.
    /// </summary>
    private static uint[] BuildTable()
    {
        uint[] table = new uint[256];
        for (uint value = 0; value < 256; value++)
        {
            uint entry = value;
            for (int bit = 0; bit < 8; bit++)
            {
                entry = (entry & 1) != 0 ? 0xEDB88320u ^ (entry >> 1) : entry >> 1;
            }

            table[value] = entry;
        }

        return table;
    }
}
