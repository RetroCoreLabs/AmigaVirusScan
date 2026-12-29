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
/// Looks at the build of an AmigaDOS program file: a header, then blocks called hunks.
/// </summary>
/// <remarks>
/// A program that a virus was taken out of must still be one AmigaDOS can load. This walks the file the way the
/// loader does (dos/doshunks.h, "The AmigaDOS Manual"), without running anything.
/// </remarks>
public static class AmigaProgram
{
    private const uint HunkName = 0x3E8;
    private const uint HunkCode = 0x3E9;
    private const uint HunkData = 0x3EA;
    private const uint HunkBss = 0x3EB;
    private const uint HunkReloc32 = 0x3EC;
    private const uint HunkReloc16 = 0x3ED;
    private const uint HunkReloc8 = 0x3EE;
    private const uint HunkSymbol = 0x3F0;
    private const uint HunkDebug = 0x3F1;
    private const uint HunkEnd = 0x3F2;
    private const uint HunkHeader = 0x3F3;
    private const uint HunkOverlay = 0x3F5;
    private const uint HunkBreak = 0x3F6;
    private const uint HunkDrel32 = 0x3F7;
    private const uint HunkReloc32Short = 0x3FC;

    // The two top bits of a size or type say which kind of memory it goes in.
    private const uint MemoryBits = 0xC0000000;

    /// <summary>
    /// Says what is wrong with a program file.
    /// </summary>
    /// <param name="file">
    /// The file.
    /// </param>
    /// <returns>
    /// Empty when AmigaDOS can load it, otherwise the first thing that is wrong.
    /// </returns>
    public static string WhyNotWhole(ReadOnlySpan<byte> file)
    {
        Reader read = new(file);
        if (read.Next() != HunkHeader)
        {
            return "it is not a program";
        }

        // Names of resident libraries, which no program that can be loaded has; then how many hunks there are.
        if (read.Next() != 0)
        {
            return "its header names libraries";
        }

        read.Next();
        uint first = read.Next();
        uint last = read.Next();
        if (read.PastEnd || last < first || last - first > 0xFFFF)
        {
            return "its header is wrong";
        }

        uint hunks = last - first + 1;
        int sizes = read.At;
        for (uint i = 0; i < hunks; i++)
        {
            if ((read.Next() & MemoryBits) == MemoryBits)
            {
                read.Next(); // the kind of memory in a word of its own
            }
        }

        Reader size = new(file) { At = sizes };
        uint done = 0;
        bool open = false; // a hunk has begun and its end has not come yet
        while (done < hunks || open)
        {
            uint type = read.Next();
            if (read.PastEnd)
            {
                // The loader takes the end of the file for the end of the last hunk.
                return open && done == hunks && read.At == file.Length + 4 ? string.Empty : "it is cut short";
            }

            type &= ~MemoryBits;
            switch (type)
            {
                case HunkCode or HunkData or HunkBss:
                {
                    if (done == hunks)
                    {
                        return "it has more parts than its header says";
                    }

                    uint room = size.Next();
                    if ((room & MemoryBits) == MemoryBits)
                    {
                        size.Next();
                    }

                    uint length = read.Next() & ~MemoryBits;
                    if (length > (room & ~MemoryBits))
                    {
                        return "part " + (done + 1) + " is larger than its header says";
                    }

                    if (type != HunkBss)
                    {
                        read.Skip(length);
                    }

                    done++;
                    open = true;
                    break;
                }

                case HunkReloc32 or HunkReloc16 or HunkReloc8:
                    for (uint count = read.Next(); count != 0 && !read.PastEnd; count = read.Next())
                    {
                        if (read.Next() >= hunks)
                        {
                            return "part " + done + " points to a part that is not there";
                        }

                        read.Skip(count);
                    }

                    break;

                case HunkReloc32Short or HunkDrel32:
                {

                    for (uint count = read.NextWord(); count != 0 && !read.PastEnd; count = read.NextWord())
                    {
                        if (read.NextWord() >= hunks)
                        {
                            return "part " + done + " points to a part that is not there";
                        }

                        read.SkipWords(count);

                    }

                    read.Align();
                    break;
                }

                case HunkSymbol:
                    for (uint length = read.Next(); length != 0 && !read.PastEnd; length = read.Next())
                    {
                        read.Skip((length & 0xFFFFFF) + 1);
                    }

                    break;

                case HunkName or HunkDebug:
                    read.Skip(read.Next());
                    break;

                case HunkEnd:
                    open = false;
                    break;

                case HunkOverlay or HunkBreak:
                    return done == hunks ? string.Empty : "it has fewer parts than its header says";

                default:
                    return "part " + done + " holds something that is not known ($" + type.ToString("X", System.Globalization.CultureInfo.InvariantCulture) + ")";
            }

            if (read.PastEnd)
            {
                return "it is cut short";
            }
        }

        return string.Empty;
    }

    // Reads big-endian numbers. Past the end it gives zeros and says so, so that no odd file can stop it.
    private ref struct Reader(ReadOnlySpan<byte> file)
    {
        private readonly ReadOnlySpan<byte> _file = file;

        public int At { get; set; }

        public readonly bool PastEnd => At > _file.Length;

        public uint Next()
        {
            uint value = At <= _file.Length - 4 && At >= 0 ? BinaryPrimitives.ReadUInt32BigEndian(_file.Slice(At)) : 0;
            Move(4);
            return value;
        }

        public uint NextWord()
        {
            uint value = At <= _file.Length - 2 && At >= 0 ? BinaryPrimitives.ReadUInt16BigEndian(_file.Slice(At)) : 0u;
            Move(2);
            return value;
        }

        public void Skip(uint longs) => Move(longs * 4L);

        public void SkipWords(uint words) => Move(words * 2L);

        public void Align() => At = (At + 3) & ~3;

        private void Move(long bytes) => At = (int)Math.Min(At + bytes, _file.Length + 4L);
    }
}
