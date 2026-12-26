//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

[TestFixture]
public sealed class BootBlockScannerTests
{
    private readonly BootBlockScanner _scanner = new();

    [Test]
    public void A_standard_boot_block_is_clean()
    {
        ScanResult result = Scan(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.Clean));
        Assert.That(result.StandardKind, Is.EqualTo(StandardBootKind.Kickstart1x));
        Assert.That(result.NeedsRepair, Is.False);
        Assert.That(result.Bootable, Is.True);
    }

    [Test]
    public void A_standard_boot_block_with_a_wrong_checksum_is_not_bootable()
    {
        byte[] block = StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 1);
        block[BootBlock.ChecksumOffset] ^= 0xFF;

        ScanResult result = Scan(block);

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.NotBootable));
        Assert.That(result.ChecksumValid, Is.False);
    }

    [Test]
    public void A_disk_without_boot_code_is_not_bootable()
    {
        ScanResult result = Scan(StandardBootBlocks.BuildNotBootable(0));

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.NotBootable));
        Assert.That(result.Title, Is.EqualTo("No boot code"));
    }

    [Test]
    public void Unknown_code_with_both_virus_behaviours_is_suspicious()
    {
        ScanResult result = Scan(TestBlocks.Bootable(TestBlocks.VirusLikeCode));

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.Suspicious));
        Assert.That(result.NeedsRepair, Is.True);
        Assert.That(result.Match, Is.Null);
    }

    [Test]
    public void The_same_virus_like_code_with_a_wrong_checksum_cannot_run_and_is_not_bootable()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        block[BootBlock.ChecksumOffset] ^= 0xFF;

        ScanResult result = Scan(block);

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.NotBootable));
        Assert.That(result.NeedsRepair, Is.False);
    }

    [Test]
    public void Unknown_code_that_only_loads_is_unknown_not_suspicious()
    {
        ScanResult result = Scan(TestBlocks.Bootable(TestBlocks.LoaderCode));

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.Unknown));
        Assert.That(result.NeedsRepair, Is.False);
    }

    [Test]
    public void A_database_virus_is_reported_by_name()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.LoaderCode);
        string crc = BootBlockDatabase.ComputeDatabaseCrc(block).ToString("X", CultureInfo.InvariantCulture);
        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Example Virus", string.Empty, "v", crc));
        BootBlockScanner scanner = new(BootBlockDatabase.Load(brain, null, null));

        ScanResult result = scanner.Scan(AdfImage.FromBytes("test.adf", TestBlocks.DiskImage(block)));

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.Virus));
        Assert.That(result.Title, Is.EqualTo("Example Virus"));
        Assert.That(result.NeedsRepair, Is.True);
    }

    [Test]
    public void A_database_entry_of_another_class_is_known_harmless()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        string crc = BootBlockDatabase.ComputeDatabaseCrc(block).ToString("X", CultureInfo.InvariantCulture);
        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Example Virus Killer", string.Empty, "u", crc));
        BootBlockScanner scanner = new(BootBlockDatabase.Load(brain, null, null));

        ScanResult result = scanner.Scan(AdfImage.FromBytes("test.adf", TestBlocks.DiskImage(block)));

        // The database knows it by name, so its virus-like behaviour does not make it suspicious.
        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.KnownHarmless));
        Assert.That(result.Analysis.LooksLikeVirus, Is.True);
    }

    [Test]
    public void A_block_that_is_not_AmigaDOS_is_not_bootable()
    {
        byte[] block = new byte[BootBlock.Size];
        new Random(77).NextBytes(block);
        block[0] = (byte)'X';

        ScanResult result = Scan(block);

        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.NotBootable));
        Assert.That(result.HasDosSignature, Is.False);
    }

    [Test]
    public void Blocks_overwritten_by_Lamer_Exterminator_are_listed()
    {
        byte[] image = TestBlocks.DiskImage(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));
        FillBlock(image, 500, "Lamer!");
        FillBlock(image, 901, "LAMER!");
        "LAMER!!!LAMER!!!"u8.CopyTo(image.AsSpan(1500 * BootBlock.SectorSize));

        ScanResult result = _scanner.Scan(AdfImage.FromBytes("test.adf", image));

        Assert.That(result.LamerDamagedBlocks, Is.EqualTo(new[] { 500, 901, 1500 }));
    }

    [Test]
    public void A_healthy_disk_has_no_Lamer_damage()
    {
        ScanResult result = Scan(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));

        Assert.That(result.LamerDamagedBlocks, Is.Empty);
    }

    [Test]
    public void A_gzip_compressed_image_is_scanned_and_flagged_as_compressed()
    {
        byte[] image = TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode));
        using MemoryStream packed = new();
        using (GZipStream gzip = new(packed, CompressionLevel.Fastest, leaveOpen: true))
        {
            gzip.Write(image);
        }

        ScanResult result = _scanner.Scan(AdfImage.FromBytes("test.adz", packed.ToArray()));

        Assert.That(result.Container, Is.EqualTo(AdfContainer.Gzip));
        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.Suspicious));
        Assert.That(result.ImageLength, Is.EqualTo(AdfImage.DoubleDensitySize));
        Assert.That(result.Warnings, Has.Count.EqualTo(1));
    }

    [Test]
    public void An_odd_image_size_gives_a_warning()
    {
        byte[] small = new byte[4096];
        StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0).CopyTo(small, 0);

        ScanResult result = _scanner.Scan(AdfImage.FromBytes("small.adf", small));

        Assert.That(result.DiskKind, Is.EqualTo(AdfDiskKind.NonStandard));
        Assert.That(result.Warnings, Has.Count.EqualTo(1));
        Assert.That(result.Verdict, Is.EqualTo(ScanVerdict.Clean));
    }

    [Test]
    public void An_extended_ADF_is_refused()
    {
        byte[] extended = new byte[20000];
        "UAE-1ADF"u8.CopyTo(extended);

        Assert.That(() => AdfImage.FromBytes("ext.adf", extended), Throws.TypeOf<AdfFormatException>());
    }

    [Test]
    public void A_file_shorter_than_a_boot_block_is_refused()
    {
        Assert.That(() => AdfImage.FromBytes("tiny.adf", new byte[1000]), Throws.TypeOf<AdfFormatException>());
    }

    [Test]
    public void A_high_density_image_is_recognised_by_size()
    {
        byte[] image = new byte[AdfImage.HighDensitySize];
        StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 1).CopyTo(image, 0);

        ScanResult result = _scanner.Scan(AdfImage.FromBytes("hd.adf", image));

        Assert.That(result.DiskKind, Is.EqualTo(AdfDiskKind.HighDensity));
        Assert.That(result.Warnings, Is.Empty);
    }

    private ScanResult Scan(byte[] bootBlock) => _scanner.Scan(AdfImage.FromBytes("test.adf", TestBlocks.DiskImage(bootBlock)));

    /// <summary>
    /// Fills one 512-byte block with a text repeated end to end, as the virus does.
    /// </summary>
    private static void FillBlock(byte[] image, int blockNumber, string text)
    {
        int start = blockNumber * BootBlock.SectorSize;
        for (int i = 0; i < BootBlock.SectorSize; i++)
        {
            image[start + i] = (byte)text[i % text.Length];
        }
    }
}
