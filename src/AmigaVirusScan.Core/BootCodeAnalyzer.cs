//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Collections.Generic;

namespace AmigaVirusScan.Core;

/// <summary>One thing the boot code was seen to do.</summary>
public enum BootCodeFindingKind
{
    /// <summary>Stores an address in ExecBase.ColdCapture (offset $2A): code to run very early after a reset.</summary>
    SetsColdCapture = 0,

    /// <summary>Stores an address in ExecBase.CoolCapture (offset $2E): code to run after a reset, before the system starts.</summary>
    SetsCoolCapture,

    /// <summary>Stores an address in ExecBase.WarmCapture (offset $32).</summary>
    SetsWarmCapture,

    /// <summary>Stores an address in ExecBase.KickMemPtr (offset $222): memory to keep across a reset.</summary>
    SetsKickMemPtr,

    /// <summary>Stores an address in ExecBase.KickTagPtr (offset $226): a module to start again after a reset.</summary>
    SetsKickTagPtr,

    /// <summary>Stores a value in ExecBase.KickCheckSum (offset $22A): needed for the two fields above to be honoured.</summary>
    SetsKickCheckSum,

    /// <summary>Clears one of the reset fields above. Virus killers do this to remove a virus from memory.</summary>
    ClearsResetVector,

    /// <summary>Overwrites the address of exec's DoIO (the routine every disk read and write goes through).</summary>
    PatchesDoIO,

    /// <summary>Overwrites the address of some other system library routine.</summary>
    PatchesLibraryVector,

    /// <summary>Calls exec SetFunction (-420), the official way to replace a system routine.</summary>
    CallsSetFunction,

    /// <summary>Calls exec SumKickData (-612), which computes the checksum for KickCheckSum.</summary>
    CallsSumKickData,

    /// <summary>Calls exec DoIO (-456). Normal for any boot code that loads something from disk.</summary>
    CallsDoIO,

    /// <summary>Sets up a disk WRITE command (command number 3 in an I/O request).</summary>
    WritesToDisk,

    /// <summary>Sets up a disk FORMAT command (command number 11 in an I/O request).</summary>
    FormatsDisk,
}

/// <summary>One finding of the boot code analysis: what was seen and where.</summary>
/// <param name="Kind">What the code does.</param>
/// <param name="Offset">Offset in the boot block of the instruction that does it.</param>
public readonly record struct BootCodeFinding(BootCodeFindingKind Kind, int Offset);

/// <summary>The result of analysing boot code.</summary>
public sealed class BootCodeAnalysis
{
    internal BootCodeAnalysis(BootCodeFinding[] findings, bool survivesReset, bool spreads)
    {
        Findings = findings;
        SurvivesReset = survivesReset;
        Spreads = spreads;
    }

    /// <summary>Everything that was seen, in offset order. One entry per kind (the first place it occurs).</summary>
    public IReadOnlyList<BootCodeFinding> Findings { get; }

    /// <summary>
    /// <see langword="true"/> when the code sets CoolCapture, KickMemPtr, KickTagPtr or
    /// KickCheckSum: it arranges to be run again after a reset.
    /// </summary>
    public bool SurvivesReset { get; }

    /// <summary>
    /// <see langword="true"/> when the code overwrites the DoIO address or sets up a disk write or
    /// format command: it can change disks.
    /// </summary>
    public bool Spreads { get; }

    /// <summary>
    /// <see langword="true"/> when the code both survives a reset and can change disks - the two
    /// things a boot block virus must do.
    /// </summary>
    public bool LooksLikeVirus => SurvivesReset && Spreads;
}

/// <summary>
/// Looks at the 68000 machine code of a boot block for the instructions a boot block virus needs.
/// </summary>
/// <remarks>
/// <para>
/// A boot block virus has to do two things, and both leave marks in the code:
/// </para>
/// <list type="number">
///   <item><description><b>Stay in memory across a reset.</b> The Amiga's exec keeps a few fields in its base
///   structure (ExecBase) that it honours on a reset: ColdCapture ($2A), CoolCapture ($2E),
///   WarmCapture ($32), and the trio KickMemPtr ($222), KickTagPtr ($226), KickCheckSum ($22A). A
///   virus stores its own address there. The offsets come from the structure in the system header
///   exec/execbase.h (struct Library is 34 bytes, so SoftVer is at 34, ChkBase at 38, ColdCapture
///   at 42 = $2A, and so on down the structure).</description></item>
///   <item><description><b>Write itself to the next disk.</b> Either it replaces the address of exec's DoIO
///   routine (library offset -456; the address field of that jump-table entry is at -454), so
///   every disk access passes through the virus, or it sends its own WRITE (command 3) or FORMAT
///   (command 11) to trackdisk.device. The command number goes in the io_Command field of the I/O
///   request, at offset $1C.</description></item>
/// </list>
/// <para>
/// The analysis is a pattern search, not an emulation. It walks the block two bytes at a time and
/// decodes each word as if it were the start of a MOVE instruction whose destination is
/// "displacement(address register)". For such an instruction the destination displacement follows
/// the source's extension words, so their count is worked out from the source addressing mode.
/// Words that are really data can match by accident; that is why the result is reported as a
/// suspicion with the exact findings, never as a named virus.
/// </para>
/// <para>
/// The rule was measured on the 3,564 sample boot blocks of Amiga Bootblock Reader, split by the
/// class its database gives them (383 viruses, 3,003 others):
/// </para>
/// <list type="table">
///   <listheader><term>Finding</term><description>In viruses / in others</description></listheader>
///   <item><term>Sets CoolCapture</term><description>49.3% / 5.1%</description></item>
///   <item><term>Sets KickTagPtr</term><description>30.5% / 2.1%</description></item>
///   <item><term>Sets KickCheckSum</term><description>31.6% / 2.5%</description></item>
///   <item><term>Sets ColdCapture</term><description>7.6% / 4.3% (too weak, reported but not counted)</description></item>
///   <item><term>Sets WarmCapture</term><description>5.2% / 11.6% (no use, reported but not counted)</description></item>
///   <item><term>Overwrites DoIO address</term><description>55.1% / 2.4%</description></item>
///   <item><term>Disk write command</term><description>63.2% / 5.3%</description></item>
///   <item><term>Disk format command</term><description>4.4% / 0.5%</description></item>
///   <item><term>Survives reset AND can change disks</term><description>61.1% / 2.9%</description></item>
/// </list>
/// <para>
/// The 2.9% of other boot blocks the combined rule flags are 86 samples: 42 utility boot blocks,
/// 41 old anti-virus boot blocks and 3 boot loaders. The first two kinds really do install
/// themselves across resets and watch disk access, exactly like a virus. The 39% of viruses the
/// rule misses are mostly scrambled ones (the Lamer Exterminator family), whose code cannot be
/// read without decoding it first; those are caught by the database instead.
/// </para>
/// </remarks>
public static class BootCodeAnalyzer
{
    /// <summary>exec library offset of SetFunction, as the 16-bit displacement in "jsr -420(a6)".</summary>
    private const ushort LvoSetFunction = 0xFE5C;

    /// <summary>exec library offset of DoIO, as the 16-bit displacement in "jsr -456(a6)".</summary>
    private const ushort LvoDoIO = 0xFE38;

    /// <summary>exec library offset of SumKickData, as the 16-bit displacement in "jsr -612(a6)".</summary>
    private const ushort LvoSumKickData = 0xFD9C;

    /// <summary>
    /// Distance below the library base of the ADDRESS inside DoIO's jump-table entry. An entry is
    /// six bytes, a JMP opcode word followed by a 32-bit address, so the address of the entry at
    /// -456 starts at -454.
    /// </summary>
    private const int DoIOAddressField = 454;

    /// <summary>Offset of io_Command in an I/O request (struct IORequest).</summary>
    private const ushort IoCommandOffset = 0x1C;

    /// <summary>Analyses the code of a boot block.</summary>
    /// <param name="block">The 1024 bytes of the boot block.</param>
    /// <returns>What the code was seen to do.</returns>
    /// <exception cref="ArgumentException"><paramref name="block"/> is not exactly 1024 bytes.</exception>
    public static BootCodeAnalysis Analyze(ReadOnlySpan<byte> block)
    {
        if (block.Length != BootBlock.Size)
        {
            throw new ArgumentException("A boot block is exactly 1024 bytes.", nameof(block));
        }

        // One slot per finding kind: the offset where it was first seen, or -1.
        int kindCount = Enum.GetValues<BootCodeFindingKind>().Length;
        Span<int> firstSeenAt = stackalloc int[kindCount];
        firstSeenAt.Fill(-1);

        // 68000 instructions always start on an even address, and the code starts at offset 12.
        for (int offset = BootBlock.CodeOffset; offset + 3 < BootBlock.Size; offset += 2)
        {
            ushort word = ReadWord(block, offset);

            // MOVE.L is %0010 in the top four bits, MOVE.W is %0011. The destination mode is in
            // bits 8..6; mode 5 is "16-bit displacement(address register)".
            int top = word >> 12;
            if ((top == 2 || top == 3) && ((word >> 6) & 7) == 5)
            {
                int sourceMode = (word >> 3) & 7;
                int sourceRegister = word & 7;
                int sourceWords = SourceExtensionWords(sourceMode, sourceRegister, isLong: top == 2);
                int displacementAt = offset + 2 + (2 * sourceWords);
                if (sourceWords >= 0 && displacementAt + 1 < BootBlock.Size)
                {
                    ushort displacement = ReadWord(block, displacementAt);
                    if (top == 2)
                    {
                        NoteLongMove(displacement, offset, firstSeenAt);
                    }
                    else if (displacement == IoCommandOffset && sourceMode == 7 && sourceRegister == 4)
                    {
                        // move.w #command,$1C(An): the command number is the immediate word that
                        // follows the opcode. Bit 15 marks the "extended" form of the same command.
                        int command = ReadWord(block, offset + 2) & 0x7FFF;
                        if (command == 3)
                        {
                            Note(BootCodeFindingKind.WritesToDisk, offset, firstSeenAt);
                        }
                        else if (command == 11)
                        {
                            Note(BootCodeFindingKind.FormatsDisk, offset, firstSeenAt);
                        }
                    }
                }
            }

            // CLR.L displacement(An) is $42A8..$42AF followed by the displacement.
            if ((word & 0xFFF8) == 0x42A8 && IsResetField(ReadWord(block, offset + 2)))
            {
                Note(BootCodeFindingKind.ClearsResetVector, offset, firstSeenAt);
            }

            // JSR displacement(A6) is $4EAE followed by the displacement. A6 holds the library base
            // by convention, and in a boot block that library is exec.
            if (word == 0x4EAE)
            {
                ushort displacement = ReadWord(block, offset + 2);
                if (displacement == LvoSetFunction)
                {
                    Note(BootCodeFindingKind.CallsSetFunction, offset, firstSeenAt);
                }
                else if (displacement == LvoDoIO)
                {
                    Note(BootCodeFindingKind.CallsDoIO, offset, firstSeenAt);
                }
                else if (displacement == LvoSumKickData)
                {
                    Note(BootCodeFindingKind.CallsSumKickData, offset, firstSeenAt);
                }
            }
        }

        int found = 0;
        for (int kind = 0; kind < kindCount; kind++)
        {
            if (firstSeenAt[kind] >= 0)
            {
                found++;
            }
        }

        BootCodeFinding[] findings = new BootCodeFinding[found];
        int next = 0;
        for (int kind = 0; kind < kindCount; kind++)
        {
            if (firstSeenAt[kind] >= 0)
            {
                findings[next++] = new BootCodeFinding((BootCodeFindingKind)kind, firstSeenAt[kind]);
            }
        }

        Array.Sort(findings, static (a, b) => a.Offset.CompareTo(b.Offset));

        bool survivesReset = firstSeenAt[(int)BootCodeFindingKind.SetsCoolCapture] >= 0
            || firstSeenAt[(int)BootCodeFindingKind.SetsKickMemPtr] >= 0
            || firstSeenAt[(int)BootCodeFindingKind.SetsKickTagPtr] >= 0
            || firstSeenAt[(int)BootCodeFindingKind.SetsKickCheckSum] >= 0;
        bool spreads = firstSeenAt[(int)BootCodeFindingKind.PatchesDoIO] >= 0
            || firstSeenAt[(int)BootCodeFindingKind.WritesToDisk] >= 0
            || firstSeenAt[(int)BootCodeFindingKind.FormatsDisk] >= 0;

        return new BootCodeAnalysis(findings, survivesReset, spreads);
    }

    /// <summary>Describes a finding in one plain sentence.</summary>
    /// <param name="kind">The finding.</param>
    /// <returns>The sentence.</returns>
    public static string Describe(BootCodeFindingKind kind) => kind switch
    {
        BootCodeFindingKind.SetsColdCapture => "sets ColdCapture (ExecBase+$2A): code to run early after a reset",
        BootCodeFindingKind.SetsCoolCapture => "sets CoolCapture (ExecBase+$2E): code to run after a reset",
        BootCodeFindingKind.SetsWarmCapture => "sets WarmCapture (ExecBase+$32)",
        BootCodeFindingKind.SetsKickMemPtr => "sets KickMemPtr (ExecBase+$222): memory kept across a reset",
        BootCodeFindingKind.SetsKickTagPtr => "sets KickTagPtr (ExecBase+$226): a module started again after a reset",
        BootCodeFindingKind.SetsKickCheckSum => "sets KickCheckSum (ExecBase+$22A): makes the kick fields count",
        BootCodeFindingKind.ClearsResetVector => "clears a reset field (what a virus killer does)",
        BootCodeFindingKind.PatchesDoIO => "overwrites the address of exec DoIO (-454): all disk access then passes through this code",
        BootCodeFindingKind.PatchesLibraryVector => "overwrites the address of a system library routine",
        BootCodeFindingKind.CallsSetFunction => "calls exec SetFunction (-420) to replace a system routine",
        BootCodeFindingKind.CallsSumKickData => "calls exec SumKickData (-612) to checksum the kick fields",
        BootCodeFindingKind.CallsDoIO => "calls exec DoIO (-456): reads or writes the disk (normal for a loader)",
        BootCodeFindingKind.WritesToDisk => "sets up a disk WRITE command (io_Command = 3)",
        BootCodeFindingKind.FormatsDisk => "sets up a disk FORMAT command (io_Command = 11)",
        _ => kind.ToString(),
    };

    /// <summary>Handles "MOVE.L something,displacement(An)": a reset field or a library jump-table address.</summary>
    private static void NoteLongMove(ushort displacement, int offset, Span<int> firstSeenAt)
    {
        switch (displacement)
        {
            case 0x002A:
                Note(BootCodeFindingKind.SetsColdCapture, offset, firstSeenAt);
                return;
            case 0x002E:
                Note(BootCodeFindingKind.SetsCoolCapture, offset, firstSeenAt);
                return;
            case 0x0032:
                Note(BootCodeFindingKind.SetsWarmCapture, offset, firstSeenAt);
                return;
            case 0x0222:
                Note(BootCodeFindingKind.SetsKickMemPtr, offset, firstSeenAt);
                return;
            case 0x0226:
                Note(BootCodeFindingKind.SetsKickTagPtr, offset, firstSeenAt);
                return;
            case 0x022A:
                Note(BootCodeFindingKind.SetsKickCheckSum, offset, firstSeenAt);
                return;
        }

        // A negative displacement reaches into the jump table below a library base. Entries are
        // six bytes apart starting at -6, and the address inside an entry is two bytes in, so the
        // address fields sit at -4, -10, -16, ... : distances d with (d - 4) divisible by 6.
        if (displacement >= 0x8000)
        {
            int distance = 0x10000 - displacement;
            if (distance == DoIOAddressField)
            {
                Note(BootCodeFindingKind.PatchesDoIO, offset, firstSeenAt);
            }
            else if (distance >= 4 && distance <= 1000 && (distance - 4) % 6 == 0)
            {
                Note(BootCodeFindingKind.PatchesLibraryVector, offset, firstSeenAt);
            }
        }
    }

    /// <summary>Tells whether a displacement is one of the six reset fields of ExecBase.</summary>
    private static bool IsResetField(ushort displacement) =>
        displacement is 0x002A or 0x002E or 0x0032 or 0x0222 or 0x0226 or 0x022A;

    /// <summary>
    /// Number of extension words the SOURCE operand of a MOVE takes, or -1 for a mode that does not
    /// exist on the 68000.
    /// </summary>
    /// <remarks>
    /// Modes 0..4 (Dn, An, (An), (An)+, -(An)) take none. Mode 5 (d16(An)) and 6 (d8(An,Xn)) take
    /// one. Mode 7 depends on the register field: 0 = absolute short (1 word), 1 = absolute long
    /// (2), 2 = d16(PC) (1), 3 = d8(PC,Xn) (1), 4 = immediate (2 words for a long, 1 for a word).
    /// </remarks>
    private static int SourceExtensionWords(int mode, int register, bool isLong)
    {
        if (mode <= 4)
        {
            return 0;
        }

        if (mode <= 6)
        {
            return 1;
        }

        return register switch
        {
            0 => 1,
            1 => 2,
            2 => 1,
            3 => 1,
            4 => isLong ? 2 : 1,
            _ => -1,
        };
    }

    /// <summary>Records the first offset at which a kind of finding was seen.</summary>
    private static void Note(BootCodeFindingKind kind, int offset, Span<int> firstSeenAt)
    {
        if (firstSeenAt[(int)kind] < 0)
        {
            firstSeenAt[(int)kind] = offset;
        }
    }

    /// <summary>Reads a big-endian 16-bit word.</summary>
    private static ushort ReadWord(ReadOnlySpan<byte> block, int offset) => (ushort)((block[offset] << 8) | block[offset + 1]);
}
