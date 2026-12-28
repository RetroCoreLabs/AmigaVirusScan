//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using RetroCore.Abstractions.Bus;
using RetroCore.CPU.MC68K;
using RetroCore.SystemBus;

namespace AmigaVirusScan.Core;

/// <summary>
/// A small emulated Amiga: a 68020 processor, memory, and the few system calls an Amiga library needs
/// to be loaded and called.
/// </summary>
/// <remarks>
/// <para>What is real and what is not</para>
///  - The processor runs the library's own machine code, instruction by instruction. Nothing in the
///    library is changed or replaced.
///  - There is no Kickstart ROM and no AmigaOS. The system calls (AllocMem, OpenLibrary, ...) are done
///    by this class. A call it does not know stops the run with an error that names it.
///  - The code cannot reach anything outside its own block of memory: no files, no network.
/// <para>How a system call is caught</para>
/// On an Amiga a system call is a jump to an address below the base of a library: AllocMem is 198
/// bytes below the base of exec.library. No code lies there here. Everything below
/// <see cref="CodeStart"/> belongs to this class, so when the processor is about to run an instruction
/// at such an address, the call is done here and the processor goes on after it, as an RTS would do.
/// <para>How a trap is caught</para>
/// On an illegal instruction, a division by zero and the like, the processor jumps to an address it
/// reads from the table at the bottom of memory. Each entry of the table points at a place of its own
/// between <see cref="TrapStart"/> and <see cref="TrapEnd"/>, so the place it comes to names the trap.
/// Nothing here repairs one: the run stops.
/// </remarks>
internal sealed class AmigaMachine
{
    /// <summary>
    /// Where a program is loaded. Every address below it belongs to the system.
    /// </summary>
    public const uint CodeStart = 0x20000;

    private const uint AbsExecBase = 4;      // the one fixed address of AmigaOS: a pointer to exec
    private const uint TrapStart = 0x400;    // where the processor goes on a trap: 4 bytes for each of the 256
    private const uint TrapEnd = TrapStart + 256 * 4;
    private const uint EndAddress = 0x1000;  // a call returns to here, which ends the run
    private const uint ExecBase = 0x8000;
    private const uint TaskAddress = 0xF000; // what FindTask answers: a block of zeros
    private const uint FirstOtherBase = 0x10000;
    private const uint BaseSpacing = 0x1000;
    private const uint StackTop = 0xF0000;
    private const uint HeapStart = 0x100000;
    private const uint HeapEnd = 0x2000000;

    // Files are laid here, above everything the library allocates.
    private const uint BufferStart = HeapEnd;
    private const int MemorySize = 0x4000000;

    /// <summary>
    /// The most bytes that fit in the buffer, with room for a reader that looks a little past the end.
    /// </summary>
    public const int LargestBuffer = MemorySize - (int)BufferStart - 0x10000;

    /// <summary>
    /// How many instructions one call may run before it is stopped.
    /// </summary>
    public const long NormalLimit = 400_000_000;

    // The parts of the system that are there. A library asks for them by name; one that is not in the
    // list "is not there", as on an Amiga without it.
    private static readonly string[] s_present = ["dos.library", "utility.library", "intuition.library", "trackdisk.device", "timer.device"];

    private readonly byte[] _memory = new byte[MemorySize];
    private readonly MC68KCpu _cpu;
    private readonly AmigaHeap _heap = new(HeapStart, HeapEnd);
    private readonly long _limit;

    /// <summary>
    /// Creates the machine, with nothing loaded.
    /// </summary>
    /// <param name="limit">
    /// How many instructions one call may run before it is stopped.
    /// </param>
    public AmigaMachine(long limit = NormalLimit)
    {
        _limit = limit;
        SystemBus bus = new();
        bus.InstallFastMemory(0, MemorySize - 1, _memory, isReadOnly: false, "memory");
        _cpu = new MC68KCpu(bus, CpuLevel.M68020);

        // Entries 0 and 1 are not traps but what a reset loads; AmigaOS keeps exec's address in entry 1.
        for (uint vector = 2; vector < 256; vector++)
        {
            Write32(vector * 4, TrapStart + vector * 4);
        }

        Write32(AbsExecBase, ExecBase);
        Write16(ExecBase + 20, 40);  // lib_Version: 40 is AmigaOS 3.1
        Write16(ExecBase + 296, 3);  // AttnFlags: a 68010 and a 68020 are present
        for (int i = 0; i < s_present.Length; i++)
        {
            Write16(BaseOf(i) + 20, 40);
        }
    }

    /// <summary>
    /// Bytes of heap in use now.
    /// </summary>
    public uint HeapUsed => _heap.Used;

    /// <summary>
    /// Where the file or boot block to look at is laid.
    /// </summary>
    public static uint Buffer => BufferStart;

    /// <summary>
    /// Reads a 32-bit number.
    /// </summary>
    /// <param name="address">
    /// Its address.
    /// </param>
    /// <returns>
    /// The number.
    /// </returns>
    public uint Read32(uint address) => BinaryPrimitives.ReadUInt32BigEndian(At(address, 4));

    /// <summary>
    /// Reads a 16-bit number.
    /// </summary>
    /// <param name="address">
    /// Its address.
    /// </param>
    /// <returns>
    /// The number.
    /// </returns>
    public ushort Read16(uint address) => BinaryPrimitives.ReadUInt16BigEndian(At(address, 2));

    /// <summary>
    /// Writes a 32-bit number.
    /// </summary>
    /// <param name="address">
    /// Its address.
    /// </param>
    /// <param name="value">
    /// The number.
    /// </param>
    public void Write32(uint address, uint value) => BinaryPrimitives.WriteUInt32BigEndian(At(address, 4), value);

    /// <summary>
    /// Writes a 16-bit number.
    /// </summary>
    /// <param name="address">
    /// Its address.
    /// </param>
    /// <param name="value">
    /// The number.
    /// </param>
    public void Write16(uint address, ushort value) => BinaryPrimitives.WriteUInt16BigEndian(At(address, 2), value);

    /// <summary>
    /// Gives a piece of the memory.
    /// </summary>
    /// <param name="address">
    /// Where it starts.
    /// </param>
    /// <param name="length">
    /// Its length in bytes.
    /// </param>
    /// <returns>
    /// The bytes themselves, not a copy.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The piece is not inside the memory.
    /// </exception>
    public Span<byte> At(uint address, int length)
    {
        if (length < 0 || address > (uint)MemorySize || (uint)length > (uint)MemorySize - address)
        {
            throw new VirusLibraryException("The emulated Amiga used address $" + Hex(address) + ", where it has no memory.");
        }

        return _memory.AsSpan((int)address, length);
    }

    /// <summary>
    /// Reads a text that ends with a zero byte.
    /// </summary>
    /// <param name="address">
    /// Its address; 0 gives an empty text.
    /// </param>
    /// <returns>
    /// The text. The Amiga's character set is ISO 8859-1.
    /// </returns>
    public string ReadText(uint address)
    {
        if (address == 0 || address >= MemorySize)
        {
            return string.Empty;
        }

        ReadOnlySpan<byte> rest = _memory.AsSpan((int)address, Math.Min(1024, MemorySize - (int)address));
        int length = rest.IndexOf((byte)0);
        return Encoding.Latin1.GetString(rest.Slice(0, length < 0 ? rest.Length : length));
    }

    /// <summary>
    /// Calls a routine and runs it to its end.
    /// </summary>
    /// <param name="address">
    /// Where the routine starts.
    /// </param>
    /// <param name="d0">
    /// Register D0.
    /// </param>
    /// <param name="a0">
    /// Register A0.
    /// </param>
    /// <param name="a1">
    /// Register A1.
    /// </param>
    /// <param name="a6">
    /// Register A6: the base of the library that is called. 0 gives the base of exec.library.
    /// </param>
    /// <returns>
    /// Register D0 when the routine returned.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The routine did something this machine does not have, or never returned.
    /// </exception>
    public uint Call(uint address, uint d0 = 0, uint a0 = 0, uint a1 = 0, uint a6 = 0)
    {
        ref CpuState state = ref _cpu.State;
        Write32(StackTop - 4, EndAddress);
        state.SSP = StackTop - 4;
        state.D0 = d0;
        state.A0 = a0;
        state.A1 = a1;
        state.A6 = a6 == 0 ? ExecBase : a6;
        state.PC = address;

        try
        {
            for (long i = 0; i < _limit; i++)
            {
                uint pc = state.PC;
                if (pc < CodeStart)
                {
                    if (pc == EndAddress)
                    {
                        return state.D0;
                    }

                    if (pc >= TrapStart && pc < TrapEnd)
                    {
                        throw new VirusLibraryException("The library stopped at $" + Hex(state.PPC) + ": " + (TrapVector)((pc - TrapStart) / 4));
                    }

                    SystemCall(ref state, pc);

                    // What an RTS does: take the return address off the stack and go there.
                    state.PC = Read32(state.SSP);
                    state.SSP += 4;
                    continue;
                }

                _cpu.ExecuteOne();
            }
        }
        catch (Exception error) when (error is Cpu68KTrapException or BusErrorException)
        {
            throw new VirusLibraryException("The library stopped at $" + Hex(state.PPC) + ": " + error.Message, error);
        }

        throw new VirusLibraryException("The library did not finish: it was still running after " + _limit.ToString("N0", CultureInfo.InvariantCulture) + " instructions.");
    }

    // ---------------------------------------------------------------------------------------
    // the system calls
    // ---------------------------------------------------------------------------------------

    private static uint BaseOf(int index) => FirstOtherBase + 0x800 + (uint)index * BaseSpacing;

    private static uint BaseOf(string name)
    {
        for (int i = 0; i < s_present.Length; i++)
        {
            if (s_present[i] == name)
            {
                return BaseOf(i);
            }
        }

        return 0;
    }

    // The offsets are those of exec.library in the Amiga's own list (exec_lib.fd).
    private void SystemCall(ref CpuState state, uint pc)
    {
        int offset = (int)pc - (int)ExecBase;
        switch (offset)
        {
            case -84: // MakeLibrary
                state.D0 = MakeLibrary(state.A0, state.A1, state.A2, state.D0);
                return;
            case -96: // FindResident: no other program has left itself in memory
                state.D0 = 0;
                return;
            case -132: // Forbid: nothing else runs here
            case -138: // Permit
            case -396: // AddLibrary: nobody else will look for it
            case -414: // CloseLibrary
            case -450: // CloseDevice
            case -636: // CacheClearU: the emulated processor keeps no copies of code
            case -642: // CacheClearE
                return;
            case -198: // AllocMem
                state.D0 = Allocate(state.D0);
                return;
            case -210: // FreeMem
                if (state.A1 != 0 && !_heap.Release(state.A1))
                {
                    throw new VirusLibraryException("The library gave back memory at $" + Hex(state.A1) + " that it did not have.");
                }

                return;
            case -246: // AddTail
                AddTail(state.A0, state.A1);
                return;
            case -276: // FindName
                state.D0 = BaseOf(ReadText(state.A1));
                return;
            case -294: // FindTask
                state.D0 = TaskAddress;
                return;
            case -408: // OldOpenLibrary
            case -552: // OpenLibrary
                state.D0 = BaseOf(ReadText(state.A1));
                return;
            case -444: // OpenDevice
                OpenDevice(ref state);
                return;
            case -462: // SendIO: a request to the timer. No time passes here, so it never comes back.
                return;
        }

        throw new VirusLibraryException("The library asked for a part of AmigaOS that is not provided: " + NameOfCall(pc) + ".");
    }

    private static string NameOfCall(uint pc)
    {
        if (pc < ExecBase)
        {
            return "exec.library, call " + ((int)pc - (int)ExecBase).ToString(CultureInfo.InvariantCulture);
        }

        for (int i = 0; i < s_present.Length; i++)
        {
            if (pc < BaseOf(i) && pc >= BaseOf(i) - 0x800)
            {
                return s_present[i] + ", call " + ((int)pc - (int)BaseOf(i)).ToString(CultureInfo.InvariantCulture);
            }
        }

        return "a jump to $" + Hex(pc);
    }

    private uint Allocate(uint size)
    {
        uint address = _heap.Allocate(size);
        if (address != 0)
        {
            // Always cleared, not only when MEMF_CLEAR is asked for, so a run never depends on what
            // an earlier one left behind.
            At(address, (int)size).Clear();
        }

        return address;
    }

    // Puts a node before the tail of an exec list: struct List is head, tail, tailpred; struct Node
    // is next, previous.
    private void AddTail(uint list, uint node)
    {
        uint last = Read32(list + 8);
        Write32(node, list + 4);
        Write32(node + 4, last);
        Write32(last, node);
        Write32(list + 8, node);
    }

    private void OpenDevice(ref CpuState state)
    {
        uint device = BaseOf(ReadText(state.A0));
        if (device == 0)
        {
            state.D0 = unchecked((uint)-1); // IOERR_OPENFAIL
            return;
        }

        Write32(state.A1 + 20, device); // io_Device
        At(state.A1 + 31, 1)[0] = 0;    // io_Error
        state.D0 = 0;
    }

    // Builds a library in memory: a jump table that grows down from the base, and the base itself.
    private uint MakeLibrary(uint functions, uint data, uint init, uint size)
    {
        if (data != 0 || init != 0)
        {
            throw new VirusLibraryException("The library wants a kind of MakeLibrary call that is not provided.");
        }

        // The table holds either 16-bit distances from itself (it then starts with -1) or addresses.
        bool distances = Read16(functions) == 0xFFFF;
        uint at = distances ? functions + 2 : functions;
        uint count = 0;
        while (distances ? Read16(at + count * 2) != 0xFFFF : Read32(at + count * 4) != 0xFFFFFFFF)
        {
            count++;
        }

        uint below = (count * 6 + 3) & ~3u;
        uint block = Allocate(below + size);
        if (block == 0)
        {
            return 0;
        }

        uint libraryBase = block + below;
        for (uint i = 0; i < count; i++)
        {
            uint target = distances ? functions + (uint)(short)Read16(at + i * 2) : Read32(at + i * 4);
            uint entry = libraryBase - 6 * (i + 1);
            Write16(entry, 0x4EF9); // JMP to a 32-bit address
            Write32(entry + 2, target);
        }

        Write16(libraryBase + 16, (ushort)below); // lib_NegSize
        Write16(libraryBase + 18, (ushort)size);  // lib_PosSize
        return libraryBase;
    }

    private static string Hex(uint value) => value.ToString("X8", CultureInfo.InvariantCulture);
}
