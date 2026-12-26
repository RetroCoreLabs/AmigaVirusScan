//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Globalization;
using System.Text;

namespace AmigaVirusScan.Core;

/// <summary>
/// Turns bytes into text a person can read: hex strings and a classic hex dump.
/// </summary>
public static class HexText
{
    /// <summary>
    /// Formats bytes as two-digit hex values separated by spaces, e.g. <c>44 4F 53 00</c>.
    /// </summary>
    /// <param name="bytes">
    /// The bytes to format.
    /// </param>
    /// <returns>
    /// The hex text.
    /// </returns>
    public static string Bytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return string.Empty;
        }

        StringBuilder text = new(bytes.Length * 3);
        for (int i = 0; i < bytes.Length; i++)
        {
            if (i > 0)
            {
                text.Append(' ');
            }

            text.Append(bytes[i].ToString("X2", CultureInfo.InvariantCulture));
        }

        return text.ToString();
    }

    /// <summary>
    /// Formats bytes as a hex dump: 16 bytes per line, the offset in front, the printable
    /// characters behind.
    /// </summary>
    /// <param name="bytes">
    /// The bytes to dump.
    /// </param>
    /// <returns>
    /// The dump, one line per 16 bytes, each ended by a line feed.
    /// </returns>
    public static string Dump(ReadOnlySpan<byte> bytes)
    {
        StringBuilder text = new((bytes.Length / 16 + 1) * 80);
        for (int line = 0; line < bytes.Length; line += 16)
        {
            text.Append(line.ToString("X4", CultureInfo.InvariantCulture)).Append("  ");

            for (int i = 0; i < 16; i++)
            {
                if (line + i < bytes.Length)
                {
                    text.Append(bytes[line + i].ToString("X2", CultureInfo.InvariantCulture));
                }
                else
                {
                    text.Append("  ");
                }

                // A wider gap after the eighth byte makes a column easier to find.
                text.Append(i == 7 ? "  " : " ");
            }

            text.Append(' ');
            for (int i = 0; i < 16 && line + i < bytes.Length; i++)
            {
                text.Append(PrintableChar(bytes[line + i]));
            }

            text.Append('\n');
        }

        return text.ToString();
    }

    /// <summary>
    /// Collects the readable texts in a block of bytes: every run of at least
    /// <paramref name="minimumLength"/> printable ASCII characters, separated by " | ".
    /// </summary>
    /// <param name="bytes">
    /// The bytes to search.
    /// </param>
    /// <param name="minimumLength">
    /// The shortest run worth showing.
    /// </param>
    /// <returns>
    /// The texts found, or an empty string.
    /// </returns>
    public static string ReadableTexts(ReadOnlySpan<byte> bytes, int minimumLength)
    {
        StringBuilder text = new();
        int runStart = -1;
        for (int i = 0; i <= bytes.Length; i++)
        {
            bool printable = i < bytes.Length && bytes[i] >= 0x20 && bytes[i] < 0x7F;
            if (printable)
            {
                if (runStart < 0)
                {
                    runStart = i;
                }

                continue;
            }

            if (runStart >= 0 && i - runStart >= minimumLength)
            {
                if (text.Length > 0)
                {
                    text.Append(" | ");
                }

                text.Append(Encoding.ASCII.GetString(bytes.Slice(runStart, i - runStart)));
            }

            runStart = -1;
        }

        return text.ToString();
    }

    /// <summary>
    /// Returns the character for a byte in a dump: itself when printable ASCII, a dot otherwise.
    /// </summary>
    private static char PrintableChar(byte value) => value >= 0x20 && value < 0x7F ? (char)value : '.';
}
