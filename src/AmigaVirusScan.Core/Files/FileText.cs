//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace AmigaVirusScan.Core;

/// <summary>
/// The content of an Amiga file as lines for a screen: as text, or as hex.
/// </summary>
public static class FileText
{
    /// <summary>
    /// The number of bytes that are shown as text; of a larger file the start is shown.
    /// </summary>
    public const int MostText = 4 * 1024 * 1024;

    // Longer lines are cut in pieces: a program shown as text has lines of many thousand characters.
    private const int LongestLine = 400;

    private const int TabWidth = 8;

    /// <summary>
    /// Tells if a file looks like text: no zero bytes and hardly any other control characters in its first 4096 bytes.
    /// </summary>
    /// <param name="content">
    /// The content of the file.
    /// </param>
    /// <returns>
    /// True for text, and for an empty file.
    /// </returns>
    public static bool LooksLikeText(ReadOnlySpan<byte> content)
    {
        ReadOnlySpan<byte> start = content.Slice(0, Math.Min(content.Length, 4096));
        int strange = 0;
        for (int i = 0; i < start.Length; i++)
        {
            byte b = start[i];
            if (b == 0)
            {
                return false;
            }

            if (b < 0x20 && b is not (0x09 or 0x0A or 0x0C or 0x0D or 0x1B) || b is >= 0x7F and < 0xA0 and not 0x9B)
            {
                strange++;
            }
        }

        // One in fifty, and always one: a short note can have a stray character too.
        return strange <= 1 + start.Length / 50;
    }

    /// <summary>
    /// Gives the content as lines of text, in the Amiga's letters (ISO 8859-1).
    /// </summary>
    /// <remarks>
    /// Lines end with LF as on the Amiga, or with CR LF or CR. The codes for colour and bold text that many Amiga
    /// documents hold (ESC or 9B, then numbers and a letter) are left out; any other control character is shown as a dot.
    /// </remarks>
    /// <param name="content">
    /// The content of the file.
    /// </param>
    /// <returns>
    /// The lines.
    /// </returns>
    public static IReadOnlyList<string> Lines(ReadOnlySpan<byte> content)
    {
        ReadOnlySpan<byte> bytes = content.Slice(0, Math.Min(content.Length, MostText));
        List<string> lines = [];
        StringBuilder line = new();
        for (int i = 0; i < bytes.Length; i++)
        {
            byte b = bytes[i];
            if (b is 0x0A or 0x0D)
            {
                lines.Add(line.ToString());
                line.Clear();
                if (b == 0x0D && i + 1 < bytes.Length && bytes[i + 1] == 0x0A)
                {
                    i++;
                }

                continue;
            }

            if (b == 0x9B || b == 0x1B && i + 1 < bytes.Length && bytes[i + 1] == (byte)'[')
            {
                int end = EndOfCode(bytes, b == 0x9B ? i + 1 : i + 2);
                if (end > 0)
                {
                    i = end;
                    continue;
                }
            }

            if (b == 0x09)
            {
                line.Append(' ', TabWidth - line.Length % TabWidth);
            }
            else
            {
                line.Append(b < 0x20 || b is >= 0x7F and < 0xA0 ? '.' : (char)b);
            }

            if (line.Length >= LongestLine)
            {
                lines.Add(line.ToString());
                line.Clear();
            }
        }

        if (line.Length > 0)
        {
            lines.Add(line.ToString());
        }

        return lines;
    }

    /// <summary>
    /// Gives the content as lines of hex: the place in the file, sixteen bytes, and the same bytes as letters.
    /// </summary>
    /// <param name="content">
    /// The content of the file.
    /// </param>
    /// <returns>
    /// The lines. Each is made when it is asked for, so a large file costs nothing until it is looked at.
    /// </returns>
    public static IReadOnlyList<string> HexLines(byte[] content)
    {
        ArgumentNullException.ThrowIfNull(content);
        return new Hex(content);
    }

    // The letter that ends a code such as "0;33;40m"; -1 when it is not one.
    private static int EndOfCode(ReadOnlySpan<byte> bytes, int at)
    {
        for (int i = at; i < bytes.Length && i < at + 32; i++)
        {
            if (bytes[i] is >= 0x40 and <= 0x7E)
            {
                return i;
            }

            if (bytes[i] is < 0x20 or > 0x3F)
            {
                return -1;
            }
        }

        return -1;
    }

    // A list control asks an IList for the lines on screen only; from anything else it would first copy every line.
    private sealed class Hex(byte[] content) : IReadOnlyList<string>, IList
    {
        public int Count => (content.Length + 15) / 16;

        public bool IsFixedSize => true;

        public bool IsReadOnly => true;

        public bool IsSynchronized => false;

        public object SyncRoot => this;

        public string this[int index]
        {
            get
            {
                ArgumentOutOfRangeException.ThrowIfNegative(index);
                ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);
                int at = index * 16;
                StringBuilder text = new(80);
                text.Append(at.ToString("X6", CultureInfo.InvariantCulture)).Append("  ");
                for (int i = 0; i < 16; i++)
                {
                    text.Append(at + i < content.Length ? content[at + i].ToString("X2", CultureInfo.InvariantCulture) : "  ");

                    // A wider gap after the eighth byte makes a column easier to find.
                    text.Append(i == 7 ? "  " : " ");
                }

                text.Append(' ');
                for (int i = 0; i < 16 && at + i < content.Length; i++)
                {
                    byte b = content[at + i];
                    text.Append(b < 0x20 || b is >= 0x7F and < 0xA0 ? '.' : (char)b);
                }

                return text.ToString();
            }
        }

        object? IList.this[int index]
        {
            get => this[index];
            set => throw new NotSupportedException();
        }

        public IEnumerator<string> GetEnumerator()
        {
            for (int i = 0; i < Count; i++)
            {
                yield return this[i];
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

        // Every line starts with its place in the file, so a line is found by reading that.
        public int IndexOf(object? value)
            => value is string line && line.Length > 6
                && int.TryParse(line.AsSpan(0, line.IndexOf(' ', StringComparison.Ordinal)), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int at)
                && at / 16 < Count && string.Equals(this[at / 16], line, StringComparison.Ordinal) ? at / 16 : -1;

        public bool Contains(object? value) => IndexOf(value) >= 0;

        public void CopyTo(Array array, int index)
        {
            for (int i = 0; i < Count; i++)
            {
                array.SetValue(this[i], index + i);
            }
        }

        public int Add(object? value) => throw new NotSupportedException();

        public void Clear() => throw new NotSupportedException();

        public void Insert(int index, object? value) => throw new NotSupportedException();

        public void Remove(object? value) => throw new NotSupportedException();

        public void RemoveAt(int index) => throw new NotSupportedException();
    }
}
