//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Globalization;
using System.IO;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

[TestFixture]
public sealed class BootBlockDatabaseTests
{
    [Test]
    public void The_built_in_database_loads_with_the_expected_number_of_entries()
    {
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();

        // Counted from the files with a separate script: brainfile.xml holds 2,764 records (223 of
        // class v), searchbrain.xml holds 314 (129 of class v). None is empty or marked DELETED.
        Assert.That(database.EntryCount, Is.EqualTo(2764 + 314));
        Assert.That(database.VirusCount, Is.EqualTo(223 + 129));
    }

    [Test]
    public void The_built_in_database_knows_class_names()
    {
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();

        KnownBootBlock? virus = null;
        for (int i = 0; i < database.Entries.Count; i++)
        {
            if (database.Entries[i].IsVirus)
            {
                virus = database.Entries[i];
                break;
            }
        }

        Assert.That(virus, Is.Not.Null);
        Assert.That(virus!.ClassName, Is.EqualTo("Virus"));
    }

    [Test]
    public void The_built_in_database_does_not_call_the_standard_boot_blocks_a_virus()
    {
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();

        DatabaseMatch? oneX = database.Identify(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));
        DatabaseMatch? twoX = database.Identify(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 1));

        Assert.That(oneX, Is.Not.Null, "the 1.x standard boot block should be a known entry");
        Assert.That(oneX!.Value.Entry.IsVirus, Is.False);
        Assert.That(twoX, Is.Not.Null, "the 2.x standard boot block should be a known entry");
        Assert.That(twoX!.Value.Entry.IsVirus, Is.False);
    }

    [Test]
    public void Crc_match_ignores_the_file_system_flags_byte()
    {
        byte[] ofs = TestBlocks.Bootable(TestBlocks.LoaderCode, flags: 0);
        byte[] ffs = TestBlocks.Bootable(TestBlocks.LoaderCode, flags: 1);
        string crc = BootBlockDatabase.ComputeDatabaseCrc(ofs).ToString("X", CultureInfo.InvariantCulture);

        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Test Loader", string.Empty, "bl", crc));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, null, null);

        DatabaseMatch? matchOfs = database.Identify(ofs);
        DatabaseMatch? matchFfs = database.Identify(ffs);

        Assert.That(matchOfs, Is.Not.Null);
        Assert.That(matchOfs!.Value.Method, Is.EqualTo(MatchMethod.Crc32));
        Assert.That(matchFfs, Is.Not.Null, "the same code on a Fast File System disk must match the same entry");
        Assert.That(matchFfs!.Value.Entry.Name, Is.EqualTo("Test Loader"));
    }

    [Test]
    public void Crc_list_with_several_values_matches_each_of_them()
    {
        byte[] first = TestBlocks.Bootable(TestBlocks.LoaderCode);
        byte[] second = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        string crcs = "DEADBEEF,"
            + BootBlockDatabase.ComputeDatabaseCrc(first).ToString("X", CultureInfo.InvariantCulture) + ","
            + BootBlockDatabase.ComputeDatabaseCrc(second).ToString("X", CultureInfo.InvariantCulture);

        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Two Variants", string.Empty, "u", crcs));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, null, null);

        Assert.That(database.Identify(first), Is.Not.Null);
        Assert.That(database.Identify(second), Is.Not.Null);
    }

    [Test]
    public void Seven_pairs_match_only_when_all_seven_bytes_fit()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.LoaderCode);
        block[100] = 11;
        block[200] = 22;
        block[300] = 33;
        block[400] = 44;
        block[500] = 55;
        block[600] = 66;
        block[700] = 77;
        const string Pairs = "100,11,200,22,300,33,400,44,500,55,600,66,700,77";

        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Pair Virus", Pairs, "v", string.Empty));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, null, null);

        DatabaseMatch? match = database.Identify(block);
        Assert.That(match, Is.Not.Null);
        Assert.That(match!.Value.Method, Is.EqualTo(MatchMethod.OffsetValuePairs));
        Assert.That(match.Value.Entry.IsVirus, Is.True);

        block[700] = 78;
        Assert.That(database.Identify(block), Is.Null, "six of seven is not a match");
    }

    [Test]
    public void A_pair_entry_with_the_zero_zero_pair_is_switched_off()
    {
        // An all-zero block would match seven (offset, 0) pairs. The pair (0, 0) is the original
        // program's way of marking an entry as not usable, so it must never match.
        const string Pairs = "0,0,200,0,300,0,400,0,500,0,600,0,700,0";
        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Switched Off", Pairs, "v", string.Empty));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, null, null);

        Assert.That(database.Identify(new byte[BootBlock.Size]), Is.Null);
    }

    [Test]
    public void A_damaged_pair_field_is_left_out_and_the_rest_still_loads()
    {
        // Seven records of the real brainfile.xml hold only a quote character in this field.
        using Stream brain = TestBlocks.BrainFile(
            TestBlocks.Record("Damaged", "'", "l", string.Empty)
            + TestBlocks.Record("Good", "100,1,200,2,300,3,400,4,500,5,600,6,700,7", "l", string.Empty));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, null, null);

        Assert.That(database.EntryCount, Is.EqualTo(2));
    }

    [Test]
    public void A_byte_sequence_is_found_anywhere_in_the_block()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.LoaderCode);
        "Something wonderful"u8.CopyTo(block.AsSpan(613));
        string base64 = Convert.ToBase64String("Something wonderful"u8);

        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Other", string.Empty, "u", "1"));
        using Stream search = TestBlocks.SearchFile(TestBlocks.Record("Text Virus", base64, "v", "---"));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, search, null);

        DatabaseMatch? match = database.Identify(block);
        Assert.That(match, Is.Not.Null);
        Assert.That(match!.Value.Method, Is.EqualTo(MatchMethod.ByteSequence));
        Assert.That(match.Value.Entry.Name, Is.EqualTo("Text Virus"));
    }

    [Test]
    public void Lamer_Exterminator_9_gets_a_second_pass_on_the_decoded_block()
    {
        // A block whose bytes from offset 7 on are XOR-scrambled with the key stored at offset
        // 1020. Scrambled, it matches the generic "Lamer Exterminator 9 Virus" pairs; decoded, it
        // shows the clone's own text.
        const byte Key = 0x5A;
        byte[] plain = TestBlocks.Bootable(TestBlocks.LoaderCode);
        "CLONE TEXT HERE"u8.CopyTo(plain.AsSpan(400));

        byte[] scrambled = (byte[])plain.Clone();
        for (int i = 7; i < scrambled.Length; i++)
        {
            scrambled[i] ^= Key;
        }

        // Offset 1020 is plain 0 in this block, so scrambled it holds exactly the key.
        Assert.That(scrambled[1020], Is.EqualTo(Key));

        // Seven positions of the scrambled block, at even hundreds; whatever the bytes are there.
        string pairs = string.Empty;
        for (int i = 1; i <= 7; i++)
        {
            int offset = i * 100;
            pairs += (i > 1 ? "," : string.Empty)
                + offset.ToString(CultureInfo.InvariantCulture) + ","
                + scrambled[offset].ToString(CultureInfo.InvariantCulture);
        }

        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Lamer Exterminator 9 Virus", pairs, "v", string.Empty));
        using Stream search = TestBlocks.SearchFile(TestBlocks.Record("Clone Virus", Convert.ToBase64String("CLONE TEXT HERE"u8), "v", "---"));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, search, null);

        DatabaseMatch? match = database.Identify(scrambled);

        Assert.That(match, Is.Not.Null);
        Assert.That(match!.Value.Entry.Name, Is.EqualTo("Clone Virus"));
        Assert.That(match.Value.Method, Is.EqualTo(MatchMethod.DecodedByteSequence));
    }

    [Test]
    public void An_unknown_block_gives_no_match()
    {
        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Other", string.Empty, "u", "1"));
        BootBlockDatabase database = BootBlockDatabase.Load(brain, null, null);

        Assert.That(database.Identify(TestBlocks.Bootable(TestBlocks.LoaderCode)), Is.Null);
    }
}
