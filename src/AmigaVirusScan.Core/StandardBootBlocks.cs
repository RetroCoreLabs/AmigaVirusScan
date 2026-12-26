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
/// Which of Commodore's standard boot code versions a boot block carries.
/// </summary>
public enum StandardBootKind
{
    /// <summary>
    /// Not a standard boot block.
    /// </summary>
    None = 0,

    /// <summary>
    /// The boot code the Install command of Kickstart/Workbench 1.x writes.
    /// </summary>
    Kickstart1x,

    /// <summary>
    /// The boot code the Install command of Kickstart/Workbench 2.0 and later writes.
    /// </summary>
    Kickstart2x,
}

/// <summary>
/// Commodore's two standard AmigaDOS boot blocks: recognising them, and building fresh ones to
/// write over a virus.
/// </summary>
/// <remarks>
/// <para>
/// The bytes below are the code that the AmigaDOS <c>Install</c> command writes. They were checked
/// byte for byte against two independent copies: the <c>bootblock_ofs</c> and <c>bootblock_ffs</c>
/// tables in WinUAE's disk.cpp, and the <c>stdboot1x.bbk</c> / <c>stdboot20*.bbk</c> files of Amiga
/// Bootblock Reader. The two checksums those copies carry ($C0200F19 for the 1.x block with flags
/// 0, $E33D0E72 for the 2.x block with flags 1) are what <see cref="Build"/> produces, and a unit
/// test holds that.
/// </para>
/// <para>What the 1.x code does (all it does is hand over to dos.library):</para>
/// <code>
/// 0C  43FA 0018        lea     dosname(pc),a1    ; "dos.library"
/// 10  4EAE FFA0        jsr     -96(a6)           ; exec FindResident
/// 14  4A80             tst.l   d0
/// 16  670A             beq.s   fail
/// 18  2040             movea.l d0,a0
/// 1A  2068 0016        movea.l 22(a0),a0         ; the resident's init address
/// 1E  7000             moveq   #0,d0             ; "boot is fine"
/// 20  4E75             rts
/// 22  70FF       fail: moveq   #-1,d0
/// 24  60FA             bra.s   20
/// 26  "dos.library"
/// </code>
/// <para>
/// The 2.x code first opens expansion.library version 37 and sets a flag bit in it, then does the
/// same as the 1.x code. On Kickstart 1.x that open fails and the code simply carries on, so the
/// 2.x block boots on every Kickstart.
/// </para>
/// </remarks>
public static class StandardBootBlocks
{
    /// <summary>
    /// The block number of the root block that a standard floppy boot block names: 880.
    /// </summary>
    public const uint FloppyRootBlock = 880;

    /// <summary>
    /// Boot code of Kickstart 1.x, the bytes at offsets 12..48.
    /// </summary>
    private static ReadOnlySpan<byte> Code1x =>
    [
        0x43, 0xFA, 0x00, 0x18, 0x4E, 0xAE, 0xFF, 0xA0, 0x4A, 0x80, 0x67, 0x0A, 0x20, 0x40, 0x20, 0x68,
        0x00, 0x16, 0x70, 0x00, 0x4E, 0x75, 0x70, 0xFF, 0x60, 0xFA,
        (byte)'d', (byte)'o', (byte)'s', (byte)'.', (byte)'l', (byte)'i', (byte)'b', (byte)'r', (byte)'a', (byte)'r', (byte)'y',
    ];

    /// <summary>
    /// Boot code of Kickstart 2.0 and later, the bytes at offsets 12..92.
    /// </summary>
    private static ReadOnlySpan<byte> Code2x =>
    [
        0x43, 0xFA, 0x00, 0x3E, 0x70, 0x25, 0x4E, 0xAE, 0xFD, 0xD8, 0x4A, 0x80, 0x67, 0x0C, 0x22, 0x40,
        0x08, 0xE9, 0x00, 0x06, 0x00, 0x22, 0x4E, 0xAE, 0xFE, 0x62, 0x43, 0xFA, 0x00, 0x18, 0x4E, 0xAE,
        0xFF, 0xA0, 0x4A, 0x80, 0x67, 0x0A, 0x20, 0x40, 0x20, 0x68, 0x00, 0x16, 0x70, 0x00, 0x4E, 0x75,
        0x70, 0xFF, 0x4E, 0x75,
        (byte)'d', (byte)'o', (byte)'s', (byte)'.', (byte)'l', (byte)'i', (byte)'b', (byte)'r', (byte)'a', (byte)'r', (byte)'y', 0x00,
        (byte)'e', (byte)'x', (byte)'p', (byte)'a', (byte)'n', (byte)'s', (byte)'i', (byte)'o', (byte)'n', (byte)'.',
        (byte)'l', (byte)'i', (byte)'b', (byte)'r', (byte)'a', (byte)'r', (byte)'y',
    ];

    /// <summary>
    /// Tells whether a boot block is one of Commodore's standard ones: an AmigaDOS signature, the
    /// exact standard code from offset 12, and nothing but zero bytes after it.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// Which standard code it is, or <see cref="StandardBootKind.None"/>.
    /// </returns>
    /// <remarks>
    /// The flags byte (offset 3), the checksum and the root block number are not compared: they
    /// differ from disk to disk and none of them is code. Because every byte the ROM could run is
    /// compared, a block that passes cannot hide anything.
    /// </remarks>
    public static StandardBootKind Identify(ReadOnlySpan<byte> block)
    {
        if (block.Length != BootBlock.Size || !BootBlock.HasDosSignature(block))
        {
            return StandardBootKind.None;
        }

        if (MatchesCode(block, Code1x))
        {
            return StandardBootKind.Kickstart1x;
        }

        if (MatchesCode(block, Code2x))
        {
            return StandardBootKind.Kickstart2x;
        }

        return StandardBootKind.None;
    }

    /// <summary>
    /// Builds a fresh standard boot block, checksum included.
    /// </summary>
    /// <param name="kind">
    /// Which standard code to use.
    /// </param>
    /// <param name="fileSystemFlags">
    /// The flags byte for offset 3 (0 = Old File System, 1 = Fast File System, ...).
    /// </param>
    /// <returns>
    /// A new 1024-byte boot block.
    /// </returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="kind"/> is <see cref="StandardBootKind.None"/>.
    /// </exception>
    public static byte[] Build(StandardBootKind kind, byte fileSystemFlags)
    {
        ReadOnlySpan<byte> code = kind switch
        {
            StandardBootKind.Kickstart1x => Code1x,
            StandardBootKind.Kickstart2x => Code2x,
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Pick the 1.x or the 2.x boot code."),
        };

        byte[] block = new byte[BootBlock.Size];
        block[0] = (byte)'D';
        block[1] = (byte)'O';
        block[2] = (byte)'S';
        block[BootBlock.FlagsOffset] = fileSystemFlags;
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(BootBlock.RootBlockOffset, 4), FloppyRootBlock);
        code.CopyTo(block.AsSpan(BootBlock.CodeOffset));
        BootBlock.WriteChecksum(block);
        return block;
    }

    /// <summary>
    /// Builds a boot block that does not boot: the AmigaDOS signature and flags, and zero
    /// everywhere else.
    /// </summary>
    /// <param name="fileSystemFlags">
    /// The flags byte for offset 3.
    /// </param>
    /// <returns>
    /// A new 1024-byte boot block with no code.
    /// </returns>
    /// <remarks>
    /// The checksum field is left zero on purpose. The sum of the block is then just the
    /// signature word, not $FFFFFFFF, so the Kickstart ROM refuses to run it. AmigaDOS still reads
    /// the disk normally: it only looks at the signature and flags.
    /// </remarks>
    public static byte[] BuildNotBootable(byte fileSystemFlags)
    {
        byte[] block = new byte[BootBlock.Size];
        block[0] = (byte)'D';
        block[1] = (byte)'O';
        block[2] = (byte)'S';
        block[BootBlock.FlagsOffset] = fileSystemFlags;
        return block;
    }

    /// <summary>
    /// Compares the code area of a block with one standard code, and checks the rest is zero.
    /// </summary>
    private static bool MatchesCode(ReadOnlySpan<byte> block, ReadOnlySpan<byte> code)
    {
        ReadOnlySpan<byte> area = block.Slice(BootBlock.CodeOffset);
        return area.Slice(0, code.Length).SequenceEqual(code)
            && area.Slice(code.Length).IndexOfAnyExcept((byte)0) < 0;
    }
}
