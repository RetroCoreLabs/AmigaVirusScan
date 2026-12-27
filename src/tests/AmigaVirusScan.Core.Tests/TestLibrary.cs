//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Text;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// A very small Amiga library written out by hand, with the same functions at the same offsets as
/// xvs.library. It lets the tests run the emulated Amiga without the real library.
/// </summary>
/// <remarks>
/// Its file check answers with the first byte of the file as the kind, and with the name "Test Virus".
/// Three first bytes are special: <see cref="LoopByte"/> never ends, <see cref="UnknownCallByte"/> asks
/// for a system call that does not exist here, <see cref="CrashByte"/> runs an illegal instruction.
/// </remarks>
internal static class TestLibrary
{
    public const byte LoopByte = 0xEE;
    public const byte UnknownCallByte = 0xDD;
    public const byte CrashByte = 0xCC;

    public static byte[] Build(bool selfTest = true)
    {
        Code code = new();
        code.Words(0x70FF, 0x4E75); // moveq #-1,d0; rts - a library is not a program to start

        // struct Resident
        int resident = code.Length;
        code.Words(0x4AFC);
        code.Address("resident");
        code.Address("end");
        code.Bytes(0, 33, 9, 0); // flags, version, NT_LIBRARY, priority
        code.Address("name");
        code.Address("id");
        code.Address("init");
        code.Label("resident", resident);

        code.Label("init");
        code.Words(0x41F9);                 // lea functions,a0
        code.Address("functions");
        code.Words(0x93C9, 0x95CA);         // suba.l a1,a1; suba.l a2,a2
        code.Words(0x7028, 0x7200);         // moveq #40,d0; moveq #0,d1
        code.Words(0x4EAE, 0xFFAC, 0x4E75); // jsr -84(a6) MakeLibrary; rts

        code.Label("open");
        code.Words(0x200E, 0x4E75);         // move.l a6,d0; rts
        code.Label("nothing");
        code.Words(0x7000, 0x4E75);         // moveq #0,d0; rts
        code.Label("selftest");
        code.Words(selfTest ? 0x7001 : 0x7000, 0x4E75);

        code.Label("allocobject");
        code.Words(0x7040, 0x7200);         // moveq #64,d0; moveq #0,d1
        code.Words(0x2C78, 0x0004);         // movea.l 4.w,a6
        code.Words(0x4EAE, 0xFF3A, 0x4E75); // jsr -198(a6) AllocMem; rts

        code.Label("checkboot");
        code.Words(0x2250);                 // movea.l (a0),a1
        code.Words(0x1169, 0x000C, 0x0008); // move.b 12(a1),8(a0): the first byte of the boot code
        code.Words(0x217C);                 // move.l #virus,4(a0)
        code.Address("virus");
        code.Words(0x0004, 0x4E75);

        code.Label("checkfile");
        code.Words(0x2250);                 // movea.l (a0),a1
        code.Words(0x0C11, LoopByte);       // cmpi.b #LoopByte,(a1)
        code.Words(0x67FA);                 // beq back to the compare: never ends
        code.Words(0x0C11, UnknownCallByte);
        code.Words(0x6608);                 // bne past the next two
        code.Words(0x2C78, 0x0004);         // movea.l 4.w,a6
        code.Words(0x4EAE, 0xFFC4);         // jsr -60(a6)
        code.Words(0x0C11, CrashByte);
        code.Words(0x6602, 0x4AFC);         // bne past it; illegal
        code.Words(0x1151, 0x000C);         // move.b (a1),12(a0)
        code.Words(0x217C);                 // move.l #virus,8(a0)
        code.Address("virus");
        code.Words(0x0008, 0x4E75);

        // The function table: 16-bit distances from its own start.
        code.Label("functions");
        string[] functions =
        [
            "open", "nothing", "nothing", "nothing", "selftest", "nothing", "nothing", "allocobject",
            "nothing", "nothing", "checkboot", "nothing", "nothing", "nothing", "nothing", "checkfile",
        ];
        code.Words(0xFFFF);
        for (int i = 0; i < functions.Length; i++)
        {
            code.Distance("functions", functions[i]);
        }

        code.Words(0xFFFF);
        code.Label("name");
        code.Text("xvs.library");
        code.Label("id");
        code.Text("test 1.0\r\n");
        code.Label("virus");
        code.Text("Test Virus");
        code.Label("end");
        return code.ToFile();
    }

    private sealed class Code
    {
        private readonly List<byte> _bytes = [];
        private readonly Dictionary<string, int> _labels = [];
        private readonly List<(int At, string Label)> _addresses = [];
        private readonly List<(int At, string From, string To)> _distances = [];

        public int Length => _bytes.Count;

        public void Label(string name) => Label(name, Length);

        public void Label(string name, int at) => _labels.Add(name, at);

        public void Words(params int[] words)
        {
            for (int i = 0; i < words.Length; i++)
            {
                Bytes((byte)(words[i] >> 8), (byte)words[i]);
            }
        }

        public void Bytes(params byte[] bytes) => _bytes.AddRange(bytes);

        public void Text(string text)
        {
            Bytes(Encoding.Latin1.GetBytes(text));
            Bytes(0);
            if (Length % 2 != 0)
            {
                Bytes(0);
            }
        }

        public void Address(string label)
        {
            _addresses.Add((Length, label));
            Bytes(0, 0, 0, 0);
        }

        public void Distance(string from, string to)
        {
            _distances.Add((Length, from, to));
            Bytes(0, 0);
        }

        // An AmigaDOS program file: header, one code hunk, the places that hold addresses, end.
        public byte[] ToFile()
        {
            while (Length % 4 != 0)
            {
                Bytes(0);
            }

            for (int i = 0; i < _addresses.Count; i++)
            {
                Put(_bytes, _addresses[i].At, _labels[_addresses[i].Label], 4);
            }

            for (int i = 0; i < _distances.Count; i++)
            {
                Put(_bytes, _distances[i].At, _labels[_distances[i].To] - _labels[_distances[i].From], 2);
            }

            List<int> longs = [0x3F3, 0, 1, 0, 0, Length / 4, 0x3E9, Length / 4];
            List<int> tail = [0x3EC, _addresses.Count, 0];
            for (int i = 0; i < _addresses.Count; i++)
            {
                tail.Add(_addresses[i].At);
            }

            tail.Add(0);
            tail.Add(0x3F2);

            List<byte> file = [];
            Append(file, longs);
            file.AddRange(_bytes);
            Append(file, tail);
            return file.ToArray();
        }

        private static void Append(List<byte> file, List<int> longs)
        {
            for (int i = 0; i < longs.Count; i++)
            {
                file.AddRange([0, 0, 0, 0]);
                Put(file, file.Count - 4, longs[i], 4);
            }
        }

        private static void Put(List<byte> bytes, int at, int value, int size)
        {
            for (int i = 0; i < size; i++)
            {
                bytes[at + i] = (byte)(value >> (8 * (size - 1 - i)));
            }
        }
    }
}
