//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Buffers.Binary;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

[TestFixture]
public sealed class BootBlockTests
{
    [Test]
    public void Checksum_of_the_standard_1x_block_is_the_value_two_sources_carry()
    {
        // $C0200F19 is in WinUAE's bootblock_ofs table and in Amiga Bootblock Reader's stdboot1x.bbk.
        byte[] block = StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0);

        Assert.That(BootBlock.ReadStoredChecksum(block), Is.EqualTo(0xC0200F19u));
        Assert.That(BootBlock.HasValidChecksum(block), Is.True);
    }

    [Test]
    public void Checksum_of_the_standard_2x_blocks_is_the_value_two_sources_carry()
    {
        // WinUAE's bootblock_ffs table: DOS\1 with $E33D0E72. Amiga Bootblock Reader's files give
        // the same code with flags 0, 3 and 5.
        Assert.That(BootBlock.ReadStoredChecksum(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 1)), Is.EqualTo(0xE33D0E72u));
        Assert.That(BootBlock.ReadStoredChecksum(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 0)), Is.EqualTo(0xE33D0E73u));
        Assert.That(BootBlock.ReadStoredChecksum(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 3)), Is.EqualTo(0xE33D0E70u));
        Assert.That(BootBlock.ReadStoredChecksum(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 5)), Is.EqualTo(0xE33D0E6Eu));
    }

    [Test]
    public void Sum_adds_the_carry_back_in()
    {
        // Two words that overflow 32 bits: $FFFFFFFF + $00000002 = $1_00000001, and the carry
        // comes back as +1, giving $00000002.
        byte[] block = new byte[BootBlock.Size];
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(0, 4), 0xFFFFFFFFu);
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(8, 4), 0x00000002u);

        Assert.That(BootBlock.Sum(block, skipChecksumField: true), Is.EqualTo(0x00000002u));
    }

    [Test]
    public void A_changed_byte_makes_the_checksum_wrong()
    {
        byte[] block = StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0);
        block[100] ^= 0x01;

        Assert.That(BootBlock.HasValidChecksum(block), Is.False);
        Assert.That(BootBlock.IsBootable(block), Is.False);
    }

    [Test]
    public void WriteChecksum_makes_any_block_valid()
    {
        byte[] block = new byte[BootBlock.Size];
        new Random(1234).NextBytes(block);

        BootBlock.WriteChecksum(block);

        Assert.That(BootBlock.HasValidChecksum(block), Is.True);
    }

    [Test]
    public void A_block_without_DOS_is_not_bootable_even_with_a_right_checksum()
    {
        byte[] block = new byte[BootBlock.Size];
        block[0] = (byte)'K';
        block[1] = (byte)'I';
        block[2] = (byte)'C';
        block[3] = (byte)'K';
        BootBlock.WriteChecksum(block);

        Assert.That(BootBlock.HasValidChecksum(block), Is.True);
        Assert.That(BootBlock.IsBootable(block), Is.False);
    }

    [Test]
    public void The_not_bootable_block_has_a_checksum_the_ROM_rejects()
    {
        byte[] block = StandardBootBlocks.BuildNotBootable(1);

        Assert.That(BootBlock.HasDosSignature(block), Is.True);
        Assert.That(block[BootBlock.FlagsOffset], Is.EqualTo(1));
        Assert.That(BootBlock.IsCodeEmpty(block), Is.True);
        Assert.That(BootBlock.IsBootable(block), Is.False);
    }

    [Test]
    public void Wrong_length_is_refused()
    {
        Assert.That(() => BootBlock.ComputeChecksum(new byte[512]), Throws.ArgumentException);
    }

    [TestCase((byte)0, "DOS\\0 (Old File System)")]
    [TestCase((byte)1, "DOS\\1 (Fast File System)")]
    [TestCase((byte)3, "DOS\\3 (Fast File System, international)")]
    [TestCase((byte)5, "DOS\\5 (Fast File System, directory cache)")]
    public void Disk_type_is_described_in_words(byte flags, string expected)
    {
        byte[] block = StandardBootBlocks.BuildNotBootable(flags);

        Assert.That(BootBlock.DescribeDiskType(block), Is.EqualTo(expected));
    }

    [Test]
    public void Standard_blocks_are_recognised_whatever_the_flags_byte()
    {
        Assert.That(StandardBootBlocks.Identify(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0)), Is.EqualTo(StandardBootKind.Kickstart1x));
        Assert.That(StandardBootBlocks.Identify(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 1)), Is.EqualTo(StandardBootKind.Kickstart1x));
        Assert.That(StandardBootBlocks.Identify(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 5)), Is.EqualTo(StandardBootKind.Kickstart2x));
    }

    [Test]
    public void A_standard_block_with_one_extra_byte_after_the_code_is_not_standard()
    {
        // Something hiding in the zero area behind the standard code must not pass as standard.
        byte[] block = StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0);
        block[700] = 0x4E;
        BootBlock.WriteChecksum(block);

        Assert.That(StandardBootBlocks.Identify(block), Is.EqualTo(StandardBootKind.None));
    }

    [Test]
    public void Crc32_gives_the_standard_check_value()
    {
        Assert.That(Crc32.Compute("123456789"u8), Is.EqualTo(0xCBF43926u));
    }
}
