//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Globalization;
using System.Buffers.Binary;
using System.Collections.Generic;

namespace AmigaVirusScan.Core;

/// <summary>
/// The kinds of virus the library can list. The numbers are the library's own (XVSLIST_ in xvs.h).
/// </summary>
public enum VirusListKind
{
    /// <summary>
    /// Viruses that live in the boot block of a floppy.
    /// </summary>
    Boot = 0x42,

    /// <summary>
    /// Viruses in files that are not programs.
    /// </summary>
    Data = 0x44,

    /// <summary>
    /// Programs that are themselves the virus or trojan.
    /// </summary>
    File = 0x46,

    /// <summary>
    /// Viruses that attach themselves to other programs.
    /// </summary>
    Link = 0x4C,
}

/// <summary>
/// The Amiga library xvs.library ("eXternal Virus Scanner"), running unchanged in an emulated 68020.
/// </summary>
/// <remarks>
/// <para>
/// xvs.library is the work of Georg Wittmann, Alex van Niel and Jan Erik Olausen, and is what VirusZ and
/// other Amiga virus killers ask. It is not part of this program: <see cref="XvsPackage"/> fetches the
/// authors' own package. Its functions are called the way its published documentation (xvs.doc and xvs.h
/// in the package) describes; the code is only run, never changed or taken apart.
/// </para>
/// <para>
/// One object must be used by one thread at a time. After an error the emulated Amiga is thrown away and
/// a new one is started for the next file, so one odd file never spoils the rest.
/// </para>
/// </remarks>
public sealed class XvsLibrary : IVirusLibrary
{
    // Function offsets from xvs_lib.fd in the package.
    private const int OpenOffset = -6;
    private const int SelfTestOffset = -30;
    private const int CreateVirusListOffset = -36;
    private const int FreeVirusListOffset = -42;
    private const int AllocObjectOffset = -48;
    private const int CheckBootBlockOffset = -66;
    private const int CheckFileOffset = -96;
    private const int RepairFileOffset = -102;

    private const uint BootInfoObject = 1;
    private const uint FileInfoObject = 3;
    private const byte BootVirus = 4; // XVSBT_VIRUS

    // Hunk types of an AmigaDOS program file (dos/doshunks.h).
    private const uint HunkCode = 0x3E9;
    private const uint HunkReloc32 = 0x3EC;
    private const uint HunkEnd = 0x3F2;
    private const uint HunkHeader = 0x3F3;

    private readonly byte[] _file;
    private readonly long _limit;

    private AmigaMachine? _machine;
    private uint _base;
    private uint _bootInfo;
    private uint _fileInfo;

    /// <summary>
    /// Loads and starts the library, and lets it test itself.
    /// </summary>
    /// <param name="file">
    /// The file <c>xvs.library</c>, exactly as the authors published it.
    /// </param>
    /// <exception cref="VirusLibraryException">
    /// The file is not a library this program can run, or the library's own test says it was changed.
    /// </exception>
    public XvsLibrary(byte[] file)
        : this(file, AmigaMachine.NormalLimit)
    {
    }

    /// <summary>
    /// Loads and starts the library with another limit than the normal one. For the tests.
    /// </summary>
    /// <param name="file">
    /// The library file.
    /// </param>
    /// <param name="limit">
    /// How many instructions one call may run before it is stopped.
    /// </param>
    internal XvsLibrary(byte[] file, long limit)
    {
        ArgumentNullException.ThrowIfNull(file);
        _file = file;
        _limit = limit;
        Start();
    }

    /// <inheritdoc/>
    public string Version { get; private set; } = string.Empty;

    /// <inheritdoc/>
    public int LargestFile => AmigaMachine.LargestBuffer;

    /// <summary>
    /// Bytes of the emulated Amiga's memory in use now. For the tests: it must not grow with every file.
    /// </summary>
    internal uint MemoryUsed => Machine().HeapUsed;

    /// <inheritdoc/>
    public FileCheck CheckFile(ReadOnlySpan<byte> content)
    {
        if (content.Length > LargestFile)
        {
            throw new VirusLibraryException("The file is too large to check.");
        }

        AmigaMachine machine = Machine();
        Lay(machine, content);

        // struct xvsFileInfo: buffer, length, name, then the type as one byte. After it come "the buffer was
        // changed", the error of a repair, a private byte, and the start and length of a repaired file.
        machine.At(_fileInfo, 24).Clear();
        machine.Write32(_fileInfo, AmigaMachine.Buffer);
        machine.Write32(_fileInfo + 4, (uint)content.Length);
        Call(CheckFileOffset, a0: _fileInfo);
        byte kind = machine.At(_fileInfo + 12, 1)[0];
        return new FileCheck((AmigaFileKind)kind, machine.ReadText(machine.Read32(_fileInfo + 8)));
    }

    /// <inheritdoc/>
    public FileRepair RepairFile(ReadOnlySpan<byte> content)
    {
        // The repair goes on from what the check left in the structure and in the buffer.
        FileCheck check = CheckFile(content);
        if (check.Kind != AmigaFileKind.LinkVirus)
        {
            return new FileRepair(null, check.Name, "There is no virus in it that can be taken out.");
        }

        AmigaMachine machine = Machine();
        if ((Call(RepairFileOffset, a0: _fileInfo) & 0xFFFF) == 0)
        {
            return new FileRepair(null, check.Name, WhyNotRepaired(machine.At(_fileInfo + 14, 1)[0]));
        }

        // The repaired file is a part of the buffer, not a new one.
        uint start = machine.Read32(_fileInfo + 16);
        uint length = machine.Read32(_fileInfo + 20);
        if (start < AmigaMachine.Buffer || length == 0 || length > LargestFile
            || start - AmigaMachine.Buffer > (uint)LargestFile - length)
        {
            throw new VirusLibraryException("The virus library gave a repaired file that is not in its buffer.");
        }

        return new FileRepair(machine.At(start, (int)length).ToArray(), check.Name, string.Empty);
    }

    // The error numbers XVSERR_... of xvs.h.
    private static string WhyNotRepaired(byte error) => error switch
    {
        1 => "The virus library does not repair this kind of file.",
        2 => "The program is cut short, so it cannot be repaired.",
        3 => "The program has a part the virus library does not know, so it cannot be repaired.",
        4 => "The program is damaged, so it cannot be repaired.",
        5 => "The virus library ran out of memory.",
        6 => "The virus library cannot take this virus out.",
        _ => "The virus library could not repair it (error " + error.ToString(CultureInfo.InvariantCulture) + ").",
    };

    /// <inheritdoc/>
    public BootCheck CheckBootBlock(ReadOnlySpan<byte> block)
    {
        if (block.Length != BootBlock.Size)
        {
            throw new ArgumentException("A boot block is exactly 1024 bytes.", nameof(block));
        }

        AmigaMachine machine = Machine();
        Lay(machine, block);

        // struct xvsBootInfo: buffer, name, then the type as one byte.
        machine.At(_bootInfo, 12).Clear();
        machine.Write32(_bootInfo, AmigaMachine.Buffer);
        Call(CheckBootBlockOffset, a0: _bootInfo);
        byte kind = machine.At(_bootInfo + 8, 1)[0];
        return new BootCheck(kind == BootVirus, machine.ReadText(machine.Read32(_bootInfo + 4)));
    }

    /// <summary>
    /// Lists the names of the viruses the library knows.
    /// </summary>
    /// <param name="kind">
    /// Which list.
    /// </param>
    /// <returns>
    /// The names, in the library's order.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The library could not make the list.
    /// </exception>
    public string[] VirusNames(VirusListKind kind)
    {
        AmigaMachine machine = Machine();
        uint list = Call(CreateVirusListOffset, d0: (uint)kind);
        if (list == 0)
        {
            throw new VirusLibraryException("The library did not give its list of viruses.");
        }

        // struct xvsVirusList is an exec list with the number of names after it; the name of a node is at 10.
        string[] names = new string[machine.Read16(list + 14)];
        uint node = machine.Read32(list);
        for (int i = 0; i < names.Length; i++)
        {
            names[i] = machine.ReadText(machine.Read32(node + 10));
            node = machine.Read32(node);
        }

        Call(FreeVirusListOffset, a1: list);
        return names;
    }

    // ---------------------------------------------------------------------------------------
    // starting and calling
    // ---------------------------------------------------------------------------------------

    private AmigaMachine Machine()
    {
        if (_machine == null)
        {
            Start();
        }

        return _machine!;
    }

    private static void Lay(AmigaMachine machine, ReadOnlySpan<byte> content)
    {
        content.CopyTo(machine.At(AmigaMachine.Buffer, content.Length));

        // Nothing of an earlier, longer file may follow this one.
        machine.At(AmigaMachine.Buffer + (uint)content.Length, 4096).Clear();
    }

    private uint Call(int offset, uint d0 = 0, uint a0 = 0, uint a1 = 0)
    {
        try
        {
            return _machine!.Call((uint)(_base + offset), d0, a0, a1, _base);
        }
        catch (VirusLibraryException)
        {
            // Nobody knows what state the library is in now. The next call starts a new one.
            _machine = null;
            throw;
        }
    }

    private void Start()
    {
        AmigaMachine machine = new(_limit);
        uint resident = Load(machine);
        Version = machine.ReadText(machine.Read32(resident + 18)).Trim(); // rt_IdString

        // Without RTF_AUTOINIT the entry rt_Init is a routine: A0 = the segment the code is in, as a
        // pointer divided by four, A6 = exec.library. It answers with the base of the library.
        _base = machine.Call(machine.Read32(resident + 22), a0: (AmigaMachine.CodeStart - 4) >> 2);
        if (_base == 0)
        {
            throw new VirusLibraryException("The virus library did not start.");
        }

        _machine = machine;
        if (Call(OpenOffset) == 0 || (Call(SelfTestOffset) & 0xFFFF) == 0)
        {
            _machine = null;
            throw new VirusLibraryException("The virus library's own test failed: the file is damaged or was changed.");
        }

        _bootInfo = Call(AllocObjectOffset, d0: BootInfoObject);
        _fileInfo = Call(AllocObjectOffset, d0: FileInfoObject);
        if (_bootInfo == 0 || _fileInfo == 0)
        {
            _machine = null;
            throw new VirusLibraryException("The virus library could not get memory.");
        }
    }

    // Loads the program file as AmigaDOS does, and finds the resident tag in it. The library is one
    // code hunk with addresses to correct; another layout means it is not the file that was tested.
    private uint Load(AmigaMachine machine)
    {
        int at = 0;
        if (Next(ref at) != HunkHeader || Next(ref at) != 0 || Next(ref at) != 1 || Next(ref at) != 0 || Next(ref at) != 0)
        {
            throw WrongFile();
        }

        Next(ref at); // the size again, with the kind of memory in the top bits
        if ((Next(ref at) & 0x3FFFFFFF) != HunkCode)
        {
            throw WrongFile();
        }

        uint size = Next(ref at) * 4;
        if (size > 0x80000 || size > _file.Length - at)
        {
            throw WrongFile();
        }

        // A segment in memory: its size, a pointer to the next one (none), then the code. The library
        // measures itself with that size.
        machine.Write32(AmigaMachine.CodeStart - 8, size + 8);
        machine.Write32(AmigaMachine.CodeStart - 4, 0);
        _file.AsSpan(at, (int)size).CopyTo(machine.At(AmigaMachine.CodeStart, (int)size));
        at += (int)size;

        uint hunk = Next(ref at);
        if (hunk == HunkReloc32)
        {
            for (uint count = Next(ref at); count != 0; count = Next(ref at))
            {
                if (Next(ref at) != 0)
                {
                    throw WrongFile();
                }

                for (uint i = 0; i < count; i++)
                {
                    uint offset = Next(ref at);
                    if (size < 4 || offset > size - 4)
                    {
                        throw WrongFile();
                    }

                    uint place = AmigaMachine.CodeStart + offset;
                    machine.Write32(place, machine.Read32(place) + AmigaMachine.CodeStart);
                }
            }

            hunk = Next(ref at);
        }

        if (hunk != HunkEnd)
        {
            throw WrongFile();
        }

        // struct Resident starts with the ILLEGAL instruction and a pointer to itself.
        for (uint i = 0; i + 26 <= size; i += 2)
        {
            uint place = AmigaMachine.CodeStart + i;
            if (machine.Read16(place) == 0x4AFC && machine.Read32(place + 2) == place)
            {
                return place;
            }
        }

        throw WrongFile();
    }

    private uint Next(ref int at)
    {
        if (at > _file.Length - 4)
        {
            throw WrongFile();
        }

        uint value = BinaryPrimitives.ReadUInt32BigEndian(_file.AsSpan(at, 4));
        at += 4;
        return value;
    }

    private static VirusLibraryException WrongFile() => new("The file is not a virus library this program can run.");
}
