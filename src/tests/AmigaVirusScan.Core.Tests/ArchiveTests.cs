//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using AmigaVirusScan.TestFiles;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// LhA and LZX archives: scanned like a disk, opened when they lie on a disk or in another archive, and never changed.
/// </summary>
[TestFixture]
public sealed class ArchiveTests
{
    private string _folder = string.Empty;

    [SetUp]
    public void MakeFolder() => _folder = Directory.CreateTempSubdirectory("AmigaVirusScan-").FullName;

    [TearDown]
    public void RemoveFolder() => Directory.Delete(_folder, recursive: true);

    [Test]
    public void Every_file_of_an_archive_is_checked()
    {
        byte[] archive = TestArchive.Make(("Game/Game.slave", "fine"u8.ToArray()), ("Game/data/Loader", "a BAD thing"u8.ToArray()), ("Game.info", "icon"u8.ToArray()));
        string path = Save("Game.lha", archive);

        DiskScanResult result = Scan(path);

        Assert.Multiple(() =>
        {
            Assert.That(result.IsArchive, Is.True);
            Assert.That(result.IsHardDisk, Is.False);
            Assert.That(result.Boot, Is.Null);
            Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Virus));
            Assert.That(result.NeedsFileRepair, Is.False, "an archive is only read");
            Assert.That(result.Files!.FilesChecked, Is.EqualTo(3));
            Assert.That(result.Files.Infected[0].Path, Is.EqualTo("/Game/data/Loader"));
            Assert.That(Text(result), Does.Contain("INFECTED    : /Game/data/Loader").And.Contain("an archive is only read"));
            Assert.That(File.ReadAllBytes(path), Is.EqualTo(archive), "the archive is not written to");
        });
    }

    [Test]
    public void An_archive_without_a_virus_says_so()
    {
        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("a", "fine"u8.ToArray()))));

        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.NoVirus));
        Assert.That(DiskReport.VerdictWord(result), Is.EqualTo("NO VIRUS"));
        Assert.That(DiskReport.Title(result), Is.EqualTo("Archive, no virus found in 1 file"));
    }

    [Test]
    public void Without_the_library_an_archive_is_not_called_clean()
        => Assert.That(new DiskScanner(null).ScanFile(Save("a.lha", TestArchive.Make(("a", [1])))).Verdict, Is.EqualTo(DiskVerdict.NotChecked));

    [Test]
    public void Archives_and_disk_images_inside_are_opened_as_deep_as_they_go()
    {
        byte[] floppy = DiskScannerTests.Floppy(disk => disk.WriteFile("/Deep", "BAD"u8.ToArray()));
        byte[] inner = TestArchive.Make(("Disk.1", floppy), ("fine", "fine"u8.ToArray()));

        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("Sub/inner.lha", inner))));

        Assert.Multiple(() =>
        {
            Assert.That(result.Files!.Infected, Has.Count.EqualTo(1));
            Assert.That(result.Files.Infected[0].Path, Is.EqualTo("/Sub/inner.lha/Disk.1/Deep"));
            Assert.That(result.Files.Opened, Is.EqualTo(2));
            Assert.That(result.Files.Packed, Is.Zero, "an archive that was opened is not a packed file");
            Assert.That(result.Files.FilesChecked, Is.EqualTo(4));
        });
    }

    [Test]
    public void An_archive_on_a_disk_is_opened_and_the_disk_has_nothing_to_repair_for_it()
    {
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk => disk.WriteFile("/a.lha", TestArchive.Make(("Bad", "BAD!"u8.ToArray())))));

        DiskScanResult result = Scan(path);

        Assert.That(result.Files!.Infected, Has.Count.EqualTo(1));
        Assert.That(result.Files.Infected[0].Path, Is.EqualTo("/a.lha/Bad"));
        Assert.That(result.Files.Infected[0].IsInside, Is.True);
        Assert.That(result.NeedsFileRepair, Is.False);
    }

    [Test]
    public void A_boot_block_virus_on_a_disk_image_inside_is_found_and_not_offered_for_repair()
    {
        byte[] block = TestBlocks.Bootable(TestBlocks.LoaderCode);
        string crc = BootBlockDatabase.ComputeDatabaseCrc(block).ToString("X", CultureInfo.InvariantCulture);
        using Stream brain = TestBlocks.BrainFile(TestBlocks.Record("Example Virus", string.Empty, "v", crc));
        BootBlockScanner boot = new(BootBlockDatabase.Load(brain, null, null));
        string path = Save("disk.hdf", DiskScannerTests.HardDisk(disk => disk.WriteFile(DiskScannerTests.Root(disk) + "/Disk.1", TestBlocks.DiskImage(block))));

        DiskScanResult result = new DiskScanner(new DiskScannerTests.WordLibrary(), boot: boot).ScanFile(path);

        Assert.Multiple(() =>
        {
            Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Virus));
            Assert.That(result.Files!.Infected[0].Path, Does.EndWith("/Disk.1"));
            Assert.That(result.Files.Infected[0].Check.Kind, Is.EqualTo(AmigaFileKind.BootBlockVirus));
            Assert.That(result.NeedsFileRepair, Is.False);
            Assert.That(Text(result), Does.Contain("a virus in the boot block of this disk image"));
        });
    }

    [Test]
    public void A_disk_image_inside_with_a_suspicious_boot_block_makes_the_archive_suspicious()
    {
        byte[] game = TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode));

        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("Disk.1", game))));

        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Suspicious));
        Assert.That(DiskReport.VerdictWord(result), Is.EqualTo("SUSPICIOUS"));
        Assert.That(Text(result), Does.Contain("Suspicious  : /Disk.1"));
    }

    [Test]
    public void A_damaged_archive_is_checked_up_to_the_damage_and_says_so()
    {
        byte[] first = TestArchive.Make(("Bad", "BAD"u8.ToArray()));
        byte[] both = TestArchive.Make(("Bad", "BAD"u8.ToArray()), ("Second", "fine"u8.ToArray()));
        both[first.Length - 1 + 5] ^= 1; // in the header of the second file

        DiskScanResult result = Scan(Save("a.lha", both));

        Assert.That(result.Files!.Infected, Has.Count.EqualTo(1));
        Assert.That(result.Files.NotChecked, Has.Count.EqualTo(1));
        Assert.That(result.Files.NotChecked[0], Does.Contain("damaged after Bad"));
    }

    // Taken for a floppy, the first 1024 bytes of an archive would be written over with a new boot block.
    [Test]
    public void An_archive_is_never_taken_for_a_disk_to_change()
    {
        byte[] archive = TestArchive.Make(("Bad", "BAD"u8.ToArray()), ("Big", new byte[5000]));
        string path = Save("a.lha", archive);

        Assert.That(() => AdfImage.Load(path), Throws.TypeOf<AdfFormatException>().With.Message.Contains("This is an archive"));
        Assert.That(() => FileRepairer.Plan(path, new DiskScannerTests.WordLibrary()), Throws.TypeOf<AdfFormatException>());
        Assert.That(() => DiskFileChanger.Delete(path, ["/Bad"], []), Throws.TypeOf<AdfFormatException>());
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(archive));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1), "no copy is left behind");
    }

    [Test]
    public void An_lzx_archive_is_found_in_a_folder_and_its_files_are_checked()
    {
        byte[] floppy = DiskScannerTests.Floppy(disk => disk.WriteFile("/Deep", "BAD"u8.ToArray()));
        byte[] archive = TestArchive.MakeLzx(("Game/Game.slave", "fine"u8.ToArray()), ("Game/data/Loader", "a BAD thing"u8.ToArray()), ("Game/Disk.1", floppy));
        string path = Save("Game.lzx", archive);
        List<string> files = [];
        ImageFiles.AddFromFolder(_folder, false, files, []);

        DiskScanResult result = Scan(path);

        Assert.Multiple(() =>
        {
            Assert.That(files, Is.EqualTo(new[] { path }));
            Assert.That(result.ArchiveType, Is.EqualTo("LZX"));
            Assert.That(result.Files!.FilesChecked, Is.EqualTo(4));
            Assert.That(result.Files.Infected, Has.Count.EqualTo(2));
            Assert.That(result.Files.Infected[1].Path, Is.EqualTo("/Game/data/Loader"));
            Assert.That(result.Files.Infected[0].Path, Is.EqualTo("/Game/Disk.1/Deep"));
            Assert.That(() => AdfImage.Load(path), Throws.TypeOf<AdfFormatException>(), "it is never taken for a disk to change");
            Assert.That(File.ReadAllBytes(path), Is.EqualTo(archive));
        });
    }

    [Test]
    public void An_lzx_archive_in_another_archive_is_opened()
    {
        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("inner.lzx", TestArchive.MakeLzx(("Bad", "BAD"u8.ToArray()))))));

        Assert.That(result.ArchiveType, Is.EqualTo("LhA"));
        Assert.That(result.Files!.Infected[0].Path, Is.EqualTo("/inner.lzx/Bad"));
        Assert.That(result.Files.Packed, Is.Zero);
    }

    [Test]
    public void A_damaged_lzx_archive_says_so()
    {
        byte[] both = TestArchive.MakeLzx(("Bad", "BAD"u8.ToArray()), ("Second", "fine"u8.ToArray()));
        both[TestArchive.MakeLzx(("Bad", "BAD"u8.ToArray())).Length + 5] ^= 1; // in the header of the second file

        DiskScanResult result = Scan(Save("a.lzx", both));

        Assert.That(result.Files!.Infected, Has.Count.EqualTo(1));
        Assert.That(result.Files.NotChecked, Has.Count.EqualTo(1));
        Assert.That(() => Scan(Save("b.lzx", [.. "LZX\0"u8, .. new byte[3_000_000]])), Throws.TypeOf<AdfFormatException>().With.Message.Contains("cannot be opened"));
        Assert.That(Scan(Save("c.lha", TestArchive.Make(("text", "LZX is a packer"u8.ToArray())))).Files!.Packed, Is.EqualTo(1), "it only starts like one");
    }

    [Test]
    public void An_archive_is_listed_and_read_like_a_disk()
    {
        using DiskBrowser archive = DiskBrowser.Open(Save("a.lha", TestArchive.Make(("Game/Read me", "hello"u8.ToArray()))));

        Assert.That(archive.IsArchive, Is.True);
        Assert.That(archive.List("/")[0].IsFolder, Is.True);
        Assert.That(archive.List("/Game")[0].Path, Is.EqualTo("/Game/Read me"));
        Assert.That(archive.Read("/Game/Read me").Bytes, Is.EqualTo("hello"u8.ToArray()));
    }

    // -------------------------------------------------------------------------------- helpers

    private static DiskScanResult Scan(string path) => new DiskScanner(new DiskScannerTests.WordLibrary()).ScanFile(path);

    private static string Text(DiskScanResult result)
    {
        using StringWriter text = new();
        DiskReport.WriteFiles(text, result);
        return text.ToString();
    }

    private string Save(string name, byte[] content)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, content);
        return path;
    }
}
