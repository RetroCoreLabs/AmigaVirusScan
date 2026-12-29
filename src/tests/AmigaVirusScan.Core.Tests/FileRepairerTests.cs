//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Local.Drivers;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Taking viruses out of the files on disk images. The viruses are stand-ins: the word BAD in a file is a virus
/// that can be taken out, and a file that starts with VIRUS: is a virus as a whole.
/// </summary>
[TestFixture]
public sealed class FileRepairerTests
{
    // The name of invisible characters that the Butonic virus gives its file.
    private const string Butonic = "\u00A0\u00A0\u00A0";

    // The name BGS9 gives the program whose place it takes.
    private const string HiddenByBgs9 = "\u00A0\u00A0\u00A0   \u00A0   \u00A0";

    private readonly DiskScannerTests.WordLibrary _library = new();
    private string _folder = string.Empty;

    [SetUp]
    public void MakeFolder() => _folder = Directory.CreateTempSubdirectory("AmigaVirusScan-").FullName;

    [TearDown]
    public void RemoveFolder() => Directory.Delete(_folder, recursive: true);

    [Test]
    public void A_virus_is_taken_out_and_the_file_keeps_its_date_comment_and_protection()
    {
        IDictionary<string, object>? before = null;
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk =>
        {
            disk.CreateDirectory("/C");
            disk.WriteFile("/C/Dir", "one BADBAD two"u8.ToArray());
            disk.WriteFile("/Other", "untouched"u8.ToArray());
            IExtendedAttributeSupport attributes = (IExtendedAttributeSupport)disk;
            attributes.SetFileProperties("/C/Dir", new Dictionary<string, object>
            {
                [AmigaFloppyDriver.CommentKey] = "my comment",
                [AmigaFloppyDriver.WriteKey] = false,
                [AmigaFloppyDriver.DeleteKey] = false,
            });
            before = attributes.GetFileProperties("/C/Dir");
        }));
        byte[] old = File.ReadAllBytes(path);

        FileRepairPlan plan = FileRepairer.Plan(path, _library);
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old), "a plan changes nothing");
        Assert.That(plan.Items, Has.Count.EqualTo(1));
        Assert.That(plan.Items[0].Step, Is.EqualTo(FileRepairStep.TakeOut));
        Assert.That(plan.Items[0].Virus, Is.EqualTo("Example Virus"), "the same virus twice is named once");

        FileRepairResult result = FileRepairer.Repair(plan, deleteViruses: true);

        Assert.That(result.TakenOut, Has.Count.EqualTo(1));
        Assert.That(result.BackupPath, Is.EqualTo(path + FileRepairer.BackupSuffix));
        Assert.That(File.ReadAllBytes(result.BackupPath!), Is.EqualTo(old));
        using IFileSystemDriver disk = Open(path);
        Assert.That(disk.ReadFile("/C/Dir"), Is.EqualTo("one  two"u8.ToArray()));
        Assert.That(disk.ReadFile("/Other"), Is.EqualTo("untouched"u8.ToArray()));
        IDictionary<string, object>? after = ((IExtendedAttributeSupport)disk).GetFileProperties("/C/Dir");
        Assert.That(after, Is.EquivalentTo(before!));
        Assert.That(Names(), Is.EquivalentTo(new[] { "disk.adf", "disk.adf" + FileRepairer.BackupSuffix }), "no working file is left");
        Assert.That(new DiskScanner(_library).ScanFile(path).NeedsFileRepair, Is.False);
    }

    [Test]
    public void A_second_repair_keeps_the_first_backup()
    {
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk => disk.WriteFile("/A", "BAD"u8.ToArray())));
        File.WriteAllText(path + FileRepairer.BackupSuffix, "an older one");

        FileRepairResult result = Repair(path);

        Assert.That(result.BackupPath, Is.EqualTo(path + FileRepairer.BackupSuffix + ".1"));
        Assert.That(File.ReadAllText(path + FileRepairer.BackupSuffix), Is.EqualTo("an older one"));
    }

    [Test]
    public void A_file_that_is_the_virus_is_deleted_only_when_that_is_allowed()
    {
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk =>
        {
            disk.CreateDirectory("/l");
            disk.WriteFile("/l/Disk-Validator", "VIRUS:Saddam 1"u8.ToArray());
            ((IExtendedAttributeSupport)disk).SetFileProperties("/l/Disk-Validator", new Dictionary<string, object> { [AmigaFloppyDriver.DeleteKey] = false });
        }));
        byte[] old = File.ReadAllBytes(path);
        FileRepairPlan plan = FileRepairer.Plan(path, _library);
        Assert.That(plan.Items[0].Step, Is.EqualTo(FileRepairStep.Delete));
        Assert.That(plan.HasWork(deleteViruses: false), Is.False);

        FileRepairResult kept = FileRepairer.Repair(plan, deleteViruses: false);
        Assert.That(kept.Left, Has.Count.EqualTo(1));
        Assert.That(kept.BackupPath, Is.Null, "nothing was changed, so there is nothing to keep");
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));

        FileRepairResult gone = FileRepairer.Repair(plan, deleteViruses: true);
        Assert.That(gone.Deleted, Has.Count.EqualTo(1));
        using IFileSystemDriver disk = Open(path);
        Assert.That(disk.GetMetadata("/l/Disk-Validator"), Is.Null);
    }

    [Test]
    public void The_program_that_BGS9_hid_gets_its_place_back()
    {
        byte[] program = Program("boot"u8);
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk =>
        {
            disk.CreateDirectory("/s");
            disk.WriteFile("/s/startup-sequence", "boot\nendcli\n"u8.ToArray());
            disk.WriteFile("/boot", "VIRUS:BGS9"u8.ToArray());
            disk.WriteFile("/" + HiddenByBgs9, program);
        }));

        FileRepairResult result = Repair(path);

        Assert.That(result.Deleted[0].Note, Does.Contain("put back"));
        using IFileSystemDriver disk = Open(path);
        Assert.That(disk.ReadFile("/boot"), Is.EqualTo(program));
        Assert.That(disk.GetMetadata("/" + HiddenByBgs9), Is.Null);
    }

    // Empty files with that name were made to keep the virus away.
    [Test]
    public void An_empty_file_with_the_hidden_name_is_not_put_anywhere()
    {
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk =>
        {
            disk.CreateDirectory("/s");
            disk.WriteFile("/s/startup-sequence", "echo hello\n  Boot now\n"u8.ToArray());
            disk.WriteFile("/boot", "VIRUS:BGS9"u8.ToArray());
            disk.WriteFile("/" + HiddenByBgs9, []);
        }));

        FileRepairResult result = Repair(path);

        Assert.That(result.Deleted[0].Note, Does.Contain("may stop there"));
        using IFileSystemDriver disk = Open(path);
        Assert.That(disk.GetMetadata("/boot"), Is.Null);
        Assert.That(disk.GetMetadata("/" + HiddenByBgs9), Is.Not.Null);
    }

    // The virus puts its line in the data block and leaves the length in the header as it was, so the script read as a
    // file has lost its end.
    [Test]
    public void The_line_of_Butonic_is_taken_out_of_the_start_up_script()
    {
        byte[] script = "real\nWeirdDreams\n\n"u8.ToArray();
        byte[] image = DiskScannerTests.Floppy(disk =>
        {
            disk.CreateDirectory("/s");
            disk.WriteFile("/s/Startup-Sequence", [0xA0, 0xA0, 0xA0, (byte)' ', 0x9B, (byte)'A', (byte)'\n', .. script]);
            disk.WriteFile("/" + Butonic, "VIRUS:Butonic 3.00"u8.ToArray());
        });
        SetLengthInHeader(image, "Startup-Sequence"u8, script.Length);
        string path = Save("disk.adf", image);

        FileRepairResult result = Repair(path);

        Assert.That(result.Deleted[0].Note, Does.Contain("taken out"));
        using IFileSystemDriver disk = Open(path);
        Assert.That(disk.ReadFile("/s/Startup-Sequence"), Is.EqualTo(script));
        Assert.That(disk.GetMetadata("/" + Butonic), Is.Null);
    }

    [Test]
    public void Scrambled_blocks_are_put_right_on_the_disk()
    {
        byte[] whole = DiskScannerTests.Floppy(disk => disk.WriteFile("/Icon", "FINDMEHERE"u8.ToArray()));
        byte[] scrambled = (byte[])whole.Clone();
        DiskScannerTests.Scramble(scrambled, "FINDMEHERE"u8);
        string path = Save("disk.adf", scrambled);
        Assert.That(new DiskScanner(_library).ScanFile(path).NeedsFileRepair, Is.True);

        FileRepairResult result = Repair(path);

        Assert.That(result.ScrambledBlocks, Is.EqualTo(1));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(whole));
    }

    [Test]
    public void A_repair_that_would_break_the_program_is_not_done()
    {
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk => disk.WriteFile("/Prog", Program("BADx"u8))));
        byte[] old = File.ReadAllBytes(path);

        FileRepairPlan plan = FileRepairer.Plan(path, _library);

        Assert.That(plan.Items[0].Step, Is.EqualTo(FileRepairStep.Leave));
        Assert.That(plan.Items[0].Note, Does.Contain("not a program that works"));
        FileRepairer.Repair(plan, deleteViruses: true);
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));
    }

    [Test]
    public void A_disk_that_changed_after_the_plan_is_not_touched()
    {
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk => disk.WriteFile("/A", "BAD one"u8.ToArray())));
        FileRepairPlan plan = FileRepairer.Plan(path, _library);
        byte[] other = DiskScannerTests.Floppy(disk => disk.WriteFile("/A", "another file"u8.ToArray()));
        File.WriteAllBytes(path, other);

        Assert.That(() => FileRepairer.Repair(plan, deleteViruses: true), Throws.TypeOf<RepairException>().With.Message.Contains("Scan the disk again"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(other));
        Assert.That(Names(), Is.EqualTo(new[] { "disk.adf" }));
    }

    [Test]
    public void Stray_bytes_after_the_last_track_stay()
    {
        string path = Save("disk.adf", [.. DiskScannerTests.Floppy(disk => disk.WriteFile("/A", "BAD"u8.ToArray())), 0x55]);

        Repair(path);

        byte[] image = File.ReadAllBytes(path);
        Assert.That(image, Has.Length.EqualTo(901121));
        Assert.That(image[^1], Is.EqualTo(0x55));
    }

    [Test]
    public void A_hard_disk_is_repaired_too()
    {
        string root = string.Empty;
        string path = Save("disk.hdf", DiskScannerTests.HardDisk(disk =>
        {
            root = DiskScannerTests.Root(disk);
            disk.WriteFile(root + "/A", "one BAD"u8.ToArray());
            disk.WriteFile(root + "/B", "VIRUS:Example"u8.ToArray());
            disk.WriteFile(root + "/D", "VIRUS:Saddam 1"u8.ToArray());
            disk.WriteFile(root + "/Other", "untouched"u8.ToArray());
        }));
        byte[] old = File.ReadAllBytes(path);

        FileRepairResult result = Repair(path);

        Assert.That(result.TakenOut, Has.Count.EqualTo(1));
        Assert.That(result.Deleted, Has.Count.EqualTo(1));
        Assert.That(result.Left, Has.Count.EqualTo(1), "what it scrambled is not put right on a hard disk, so it stays");
        Assert.That(File.ReadAllBytes(result.BackupPath!), Is.EqualTo(old));
        using IFileSystemDriver disk = AmigaDisk.OpenHardDisk(path)!;
        Assert.That(disk.ReadFile(root + "/A"), Is.EqualTo("one "u8.ToArray()));
        Assert.That(disk.GetMetadata(root + "/B"), Is.Null);
        Assert.That(disk.GetMetadata(root + "/D"), Is.Not.Null);
        Assert.That(disk.ReadFile(root + "/Other"), Is.EqualTo("untouched"u8.ToArray()));
    }

    [Test]
    public void A_compressed_image_is_not_changed()
    {
        using MemoryStream packed = new();
        using (System.IO.Compression.GZipStream zip = new(packed, System.IO.Compression.CompressionMode.Compress))
        {
            zip.Write(DiskScannerTests.Floppy(disk => disk.WriteFile("/A", "BAD"u8.ToArray())));
        }

        string path = Save("disk.adz", packed.ToArray());

        Assert.That(() => FileRepairer.Plan(path, _library), Throws.TypeOf<RepairException>());
    }

    // -------------------------------------------------------------------------------- helpers

    private FileRepairResult Repair(string path) => FileRepairer.Repair(FileRepairer.Plan(path, _library), deleteViruses: true);

    private static IFileSystemDriver Open(string path) => AmigaDisk.OpenFloppy(AdfImage.Load(path), out _)!;

    private string Save(string name, byte[] content)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    private string[] Names()
    {
        string[] names = Directory.GetFileSystemEntries(_folder);
        for (int i = 0; i < names.Length; i++)
        {
            names[i] = Path.GetFileName(names[i]);
        }

        return names;
    }

    // The smallest program AmigaDOS loads: a header that says one part, the part, and its end.
    private static byte[] Program(ReadOnlySpan<byte> code)
    {
        uint words = (uint)code.Length / 4;
        uint[] head = [0x3F3, 0, 1, 0, 0, words, 0x3E9, words];
        byte[] file = new byte[head.Length * 4 + code.Length + 4];
        for (int i = 0; i < head.Length; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(file.AsSpan(4 * i), head[i]);
        }

        code.CopyTo(file.AsSpan(head.Length * 4));
        BinaryPrimitives.WriteUInt32BigEndian(file.AsSpan(file.Length - 4), 0x3F2);
        return file;
    }

    private static void SetLengthInHeader(byte[] image, ReadOnlySpan<byte> name, int length)
    {
        Span<byte> block = image.AsSpan(image.AsSpan().IndexOf(name) / 512 * 512, 512);
        BinaryPrimitives.WriteInt32BigEndian(block.Slice(324), length);
        BinaryPrimitives.WriteUInt32BigEndian(block.Slice(20), 0);
        uint sum = 0;
        for (int i = 0; i < 512; i += 4)
        {
            sum = unchecked(sum + BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i)));
        }

        BinaryPrimitives.WriteUInt32BigEndian(block.Slice(20), unchecked(0u - sum));
    }
}
