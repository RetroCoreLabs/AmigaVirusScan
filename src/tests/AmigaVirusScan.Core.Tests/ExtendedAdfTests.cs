//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using System.IO;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Images;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Extended ADF images, the format for copy-protected disks.
/// </summary>
[TestFixture]
public sealed class ExtendedAdfTests
{
    private const int TrackSize = 11 * 512;

    // Which tracks are raw bits in the Amiga's format, and which are in a format of the game's own.
    private delegate TrackAs Choice(int track);

    private enum TrackAs
    {
        Plain,
        Raw,
        OwnFormat,
    }

    [Test]
    public void All_tracks_in_the_normal_format_give_the_whole_disk([Values] bool old, [Values] bool raw)
    {
        byte[] disk = Disk();

        AdfImage image = AdfImage.FromBytes("ext.adf", Extended(disk, old, _ => raw ? TrackAs.Raw : TrackAs.Plain));

        Assert.That(image.Container, Is.EqualTo(AdfContainer.Extended));
        Assert.That(image.TracksInOwnFormat, Is.Zero);
        Assert.That(image.Data.SequenceEqual(disk), Is.True);
    }

    [Test]
    public void The_boot_block_of_a_protected_disk_is_judged_and_its_files_are_not([Values] bool old)
    {
        byte[] file = Extended(Disk(), old, track => track < 2 ? TrackAs.Plain : TrackAs.OwnFormat);

        DiskScanResult result = new DiskScanner(new DiskScannerTests.WordLibrary()).Scan(AdfImage.FromBytes("game.adf", file));

        Assert.That(result.Boot!.Verdict, Is.EqualTo(ScanVerdict.Clean));
        Assert.That(result.Boot.DiskKind, Is.EqualTo(AdfDiskKind.DoubleDensity));
        Assert.That(result.Boot.Warnings, Has.Count.EqualTo(1));
        Assert.That(result.Boot.Warnings[0], Does.Contain("158 of its tracks"));
        Assert.That(result.Files, Is.Null);
        Assert.That(result.FilesNote, Is.EqualTo(DiskScanner.OwnFormatNote));
    }

    [Test]
    public void Without_a_normal_first_track_there_is_nothing_to_check([Values] bool old)
    {
        byte[] file = Extended(Disk(), old, _ => TrackAs.OwnFormat);

        Assert.That(() => AdfImage.FromBytes("game.adf", file), Throws.TypeOf<AdfFormatException>().With.Message.Contains("first track"));
    }

    [TestCase(8)]
    [TestCase(12)]
    [TestCase(200)]
    public void A_file_that_ends_in_its_table_is_refused(int length)
    {
        byte[] file = Extended(Disk(), old: false, _ => TrackAs.Plain).AsSpan(0, length).ToArray();

        Assert.That(() => AdfImage.FromBytes("cut.adf", file), Throws.TypeOf<AdfFormatException>());
    }

    [Test]
    public void It_is_never_changed()
    {
        string path = Path.GetTempFileName();
        try
        {
            byte[] file = Extended(Disk(), old: true, _ => TrackAs.Plain);
            File.WriteAllBytes(path, file);
            AdfImage image = AdfImage.Load(path);

            Assert.That(() => BootBlockRepairer.Repair(image, new RepairOptions()), Throws.TypeOf<RepairException>().With.Message.Contains("extended ADF"));
            Assert.That(() => image.WriteBootBlock(new byte[BootBlock.Size]), Throws.TypeOf<NotSupportedException>());
            Assert.That(File.ReadAllBytes(path), Is.EqualTo(file));
            Assert.That(File.Exists(path + BootBlockRepairer.BackupSuffix), Is.False);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // Every sector different, so that one in the wrong place is seen.
    private static byte[] Disk()
    {
        byte[] disk = new byte[AdfImage.DoubleDensitySize];
        new Random(1).NextBytes(disk);
        StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0).CopyTo(disk, 0);
        return disk;
    }

    private static byte[] Extended(byte[] disk, bool old, Choice choice)
    {
        using MemoryStream table = new();
        using MemoryStream data = new();
        Span<byte> entry = stackalloc byte[12];
        table.Write(old ? "UAE--ADF"u8 : "UAE-1ADF"u8);
        if (!old)
        {
            table.Write([0, 0, 0, 160]);
        }

        for (int i = 0; i < 160; i++)
        {
            TrackAs how = choice(i);
            byte[] bytes = disk.AsSpan(i * TrackSize, TrackSize).ToArray();
            ushort sync = 0;
            if (how == TrackAs.Raw)
            {
                byte[] bits = AmigaTrackCoder.Encode(bytes, i).Bits;

                // The old form starts at a sync word, which is in the table and not in the data. The gap comes first
                // in the track made here, so it is turned round to start at the first sync word.
                int start = old ? bits.AsSpan().IndexOf<byte>([0x44, 0x89]) : 0;
                sync = old ? (ushort)0x4489 : (ushort)0;
                bytes = [.. bits.AsSpan(start + (old ? 2 : 0)), .. bits.AsSpan(0, start)];
            }
            else if (how == TrackAs.OwnFormat)
            {
                sync = old ? (ushort)0x9521 : (ushort)0;
                bytes = new byte[13640];
                bytes.AsSpan().Fill(0xAA);
            }

            entry.Clear();
            if (old)
            {
                BinaryPrimitives.WriteUInt16BigEndian(entry, sync);
                BinaryPrimitives.WriteUInt16BigEndian(entry.Slice(2), (ushort)bytes.Length);
                table.Write(entry.Slice(0, 4));
            }
            else
            {
                entry[3] = how == TrackAs.Plain ? (byte)0 : (byte)1;
                BinaryPrimitives.WriteInt32BigEndian(entry.Slice(4), bytes.Length);
                BinaryPrimitives.WriteInt32BigEndian(entry.Slice(8), bytes.Length * 8);
                table.Write(entry);
            }

            data.Write(bytes);
        }

        return [.. table.ToArray(), .. data.ToArray()];
    }
}
