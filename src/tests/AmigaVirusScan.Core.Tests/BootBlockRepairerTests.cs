//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.IO.Compression;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

[TestFixture]
public sealed class BootBlockRepairerTests
{
    private string _folder = string.Empty;

    [SetUp]
    public void CreateFolder()
    {
        // Each test gets a folder of its own under the system temp folder, removed afterwards.
        _folder = Path.Combine(Path.GetTempPath(), "AmigaVirusScan.Tests." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_folder);
    }

    [TearDown]
    public void RemoveFolder()
    {
        Directory.Delete(_folder, recursive: true);
    }

    [Test]
    public void Installing_a_standard_block_changes_only_the_first_1024_bytes_of_the_file()
    {
        byte[] original = TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode));
        string path = WriteImage("infected.adf", original);

        RepairResult result = BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions());

        byte[] after = File.ReadAllBytes(path);
        Assert.That(after, Has.Length.EqualTo(original.Length));
        Assert.That(after.AsSpan(0, BootBlock.Size).SequenceEqual(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0)), Is.True);
        Assert.That(after.AsSpan(BootBlock.Size).SequenceEqual(original.AsSpan(BootBlock.Size)), Is.True, "bytes after the boot block must not change");
        Assert.That(result.NewBootBlock, Is.EqualTo(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0)));
    }

    [Test]
    public void The_repaired_disk_scans_clean()
    {
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode)));
        BootBlockScanner scanner = new();
        Assert.That(scanner.ScanFile(path).Verdict, Is.EqualTo(ScanVerdict.Suspicious));

        BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions());

        Assert.That(scanner.ScanFile(path).Verdict, Is.EqualTo(ScanVerdict.Clean));
    }

    [Test]
    public void The_old_boot_block_is_saved_beside_the_image()
    {
        byte[] infected = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(infected));

        RepairResult result = BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions());

        Assert.That(result.BackupPath, Is.EqualTo(path + ".bootblock.bak"));
        Assert.That(File.ReadAllBytes(result.BackupPath!), Is.EqualTo(infected));
    }

    [Test]
    public void A_second_repair_never_overwrites_the_first_backup()
    {
        byte[] infected = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(infected));

        RepairResult first = BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions());
        RepairResult second = BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions { Action = RepairAction.MakeNotBootable });

        Assert.That(second.BackupPath, Is.EqualTo(path + ".bootblock.bak.1"));
        Assert.That(File.ReadAllBytes(first.BackupPath!), Is.EqualTo(infected), "the first backup still holds the virus block");
        Assert.That(File.ReadAllBytes(second.BackupPath!), Is.EqualTo(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0)));
    }

    [Test]
    public void No_backup_is_written_when_it_is_switched_off()
    {
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode)));

        RepairResult result = BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions { Backup = false });

        Assert.That(result.BackupPath, Is.Null);
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1));
    }

    [Test]
    public void The_file_system_flags_of_the_disk_are_kept_and_pick_the_boot_code()
    {
        string path = WriteImage("ffs.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode, flags: 1)));

        BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions());

        byte[] after = File.ReadAllBytes(path);
        Assert.That(after[BootBlock.FlagsOffset], Is.EqualTo(1));
        Assert.That(StandardBootBlocks.Identify(after.AsSpan(0, BootBlock.Size)), Is.EqualTo(StandardBootKind.Kickstart2x));
    }

    [Test]
    public void The_boot_code_version_can_be_chosen()
    {
        string path = WriteImage("ofs.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode)));

        BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions { BootCode = StandardBootKind.Kickstart2x });

        byte[] after = File.ReadAllBytes(path);
        Assert.That(StandardBootBlocks.Identify(after.AsSpan(0, BootBlock.Size)), Is.EqualTo(StandardBootKind.Kickstart2x));
        Assert.That(after[BootBlock.FlagsOffset], Is.EqualTo(0));
    }

    [Test]
    public void Making_the_disk_not_bootable_leaves_signature_and_flags_and_nothing_else()
    {
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode, flags: 3)));

        BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions { Action = RepairAction.MakeNotBootable });

        byte[] after = File.ReadAllBytes(path);
        Assert.That(after.AsSpan(0, BootBlock.Size).SequenceEqual(StandardBootBlocks.BuildNotBootable(3)), Is.True);
        Assert.That(BootBlock.IsBootable(after.AsSpan(0, BootBlock.Size)), Is.False);
    }

    [Test]
    public void A_block_without_DOS_is_not_repaired_by_guessing_and_the_file_stays_as_it_was()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        block[0] = (byte)'X';
        byte[] original = TestBlocks.DiskImage(block);
        string path = WriteImage("odd.adf", original);

        Assert.That(() => BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions()), Throws.TypeOf<RepairException>());

        Assert.That(File.ReadAllBytes(path), Is.EqualTo(original));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1), "no backup file either: nothing was started");
    }

    [Test]
    public void A_block_without_DOS_is_repaired_when_the_flags_are_named()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        block[0] = (byte)'X';
        string path = WriteImage("odd.adf", TestBlocks.DiskImage(block));

        BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions { FileSystemFlags = 1 });

        byte[] after = File.ReadAllBytes(path);
        Assert.That(after.AsSpan(0, BootBlock.Size).SequenceEqual(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 1)), Is.True);
    }

    [Test]
    public void A_boot_block_can_be_put_back_from_a_backup_file()
    {
        byte[] infected = TestBlocks.Bootable(TestBlocks.VirusLikeCode);
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(infected));
        RepairResult repair = BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions());

        BootBlockRepairer.Repair(
            AdfImage.Load(path),
            new RepairOptions { Action = RepairAction.WriteFromFile, BootBlockFile = repair.BackupPath, Backup = false });

        Assert.That(File.ReadAllBytes(path).AsSpan(0, BootBlock.Size).SequenceEqual(infected), Is.True);
    }

    [Test]
    public void A_boot_block_file_of_the_wrong_size_is_refused()
    {
        string path = WriteImage("infected.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode)));
        string wrong = Path.Combine(_folder, "wrong.bin");
        File.WriteAllBytes(wrong, new byte[512]);

        Assert.That(
            () => BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions { Action = RepairAction.WriteFromFile, BootBlockFile = wrong }),
            Throws.TypeOf<RepairException>());
    }

    [Test]
    public void A_compressed_image_is_not_changed()
    {
        byte[] image = TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode));
        string path = Path.Combine(_folder, "infected.adz");
        using (FileStream file = File.Create(path))
        using (GZipStream gzip = new(file, CompressionLevel.Fastest))
        {
            gzip.Write(image);
        }

        byte[] before = File.ReadAllBytes(path);

        Assert.That(() => BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions()), Throws.TypeOf<RepairException>());
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before));
    }

    [Test]
    public void A_file_held_by_another_program_for_a_moment_is_opened_once_it_is_let_go()
    {
        // What a virus scanner does to a file that was just written: hold it briefly with no
        // sharing. The open must wait and then succeed.
        string path = WriteImage("held.adf", TestBlocks.DiskImage(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0)));
        using FileStream holder = new(path, FileMode.Open, FileAccess.Read, FileShare.None);
        Task release = Task.Run(() =>
        {
            Thread.Sleep(300);
            holder.Dispose();
        });

        AdfImage image = AdfImage.Load(path);

        release.Wait();
        Assert.That(image.Length, Is.EqualTo(AdfImage.DoubleDensitySize));
    }

    [Test]
    public void A_file_held_for_longer_than_the_retry_limit_gives_the_original_error()
    {
        string path = WriteImage("held.adf", TestBlocks.DiskImage(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0)));
        using FileStream holder = new(path, FileMode.Open, FileAccess.Read, FileShare.None);

        IOException? error = Assert.Throws<IOException>(() => AdfImage.Load(path));

        // 32 = ERROR_SHARING_VIOLATION, the low 16 bits of HResult. The others are EWOULDBLOCK on each system.
        Assert.That(error!.HResult & 0xFFFF, Is.EqualTo(OperatingSystem.IsWindows() ? 32 : OperatingSystem.IsMacOS() ? 35 : 11));
    }

    private string WriteImage(string name, byte[] content)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, content);
        return path;
    }
}
