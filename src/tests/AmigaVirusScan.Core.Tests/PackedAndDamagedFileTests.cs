//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using AmigaVirusScan.Core;
using AmigaVirusScan.TestFiles;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Packed floppies (.dms), files packed by PowerPacker or by Rob Northen's program, and files that are damaged on the disk but can still be read.
/// </summary>
[TestFixture]
public sealed class PackedAndDamagedFileTests
{
    private string _folder = string.Empty;

    [SetUp]
    public void MakeFolder() => _folder = Directory.CreateTempSubdirectory("AmigaVirusScan-").FullName;

    [TearDown]
    public void RemoveFolder() => Directory.Delete(_folder, recursive: true);

    [Test]
    public void A_dms_floppy_is_checked_with_its_boot_block_and_files_and_never_changed()
    {
        byte[] floppy = DiskScannerTests.Floppy(disk => disk.WriteFile("/Bad", "BAD"u8.ToArray()));
        string path = Save("disk.dms", TestArchive.MakeDms(floppy));

        DiskScanResult result = Scan(path);

        Assert.Multiple(() =>
        {
            Assert.That(ImageFiles.HasImageEnding(path), Is.True);
            Assert.That(result.Boot!.Container, Is.EqualTo(AdfContainer.Dms));
            Assert.That(result.Files!.Infected[0].Path, Is.EqualTo("/Bad"));
            Assert.That(result.Files.NotChecked, Is.Empty);
            Assert.That(() => FileRepairer.Plan(path, new DiskScannerTests.WordLibrary()), Throws.TypeOf<RepairException>().With.Message.Contains(".dms"));
            Assert.That(() => BootBlockRepairer.Repair(AdfImage.Load(path), new RepairOptions()), Throws.TypeOf<RepairException>().With.Message.Contains(".dms"));
            Assert.That(() => DiskFileChanger.Delete(path, ["/Bad"], []), Throws.Exception);
            Assert.That(File.ReadAllBytes(path), Is.EqualTo(TestArchive.MakeDms(floppy)));
            Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1));
        });

        using DiskBrowser browser = DiskBrowser.Open(path);
        Assert.That(browser.Read("/Bad").Bytes, Is.EqualTo("BAD"u8.ToArray()));
    }

    [Test]
    public void A_dms_floppy_in_an_archive_is_opened()
    {
        byte[] floppy = DiskScannerTests.Floppy(disk => disk.WriteFile("/Bad", "BAD"u8.ToArray()));

        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("Game.dms", TestArchive.MakeDms(floppy)))));

        Assert.That(result.Files!.Infected[0].Path, Is.EqualTo("/Game.dms/Bad"));
        Assert.That(result.Files.Opened, Is.EqualTo(1));
        Assert.That(result.Files.Packed, Is.Zero);
    }

    // The first of two files has the boot block, the second has nothing that can be judged.
    [Test]
    public void Half_a_dms_floppy_says_what_was_not_checked()
    {
        byte[] floppy = TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode));
        byte[] first = TestArchive.MakeDms(floppy, 0, 41);
        string path = Save("a.dms", first);

        DiskScanResult result = Scan(path);
        DiskScanResult inside = Scan(Save("a.lha", TestArchive.Make(("a.dms", first))));

        Assert.Multiple(() =>
        {
            Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Suspicious));
            Assert.That(result.Files, Is.Null);
            Assert.That(result.FilesNote, Does.Contain("does not hold the whole floppy").And.Contain("0 to 40"));
            Assert.That(inside.Verdict, Is.EqualTo(DiskVerdict.Suspicious));
            Assert.That(inside.Files!.NotChecked, Has.Count.EqualTo(1));
            Assert.That(inside.Files.NotChecked[0], Does.Contain("/a.dms").And.Contain("0 to 40"));
            Assert.That(() => DiskBrowser.Open(path), Throws.TypeOf<AdfFormatException>().With.Message.Contains("0 to 40"));
            Assert.That(() => Scan(Save("b.dms", TestArchive.MakeDms(floppy, 41, 39))), Throws.TypeOf<AdfFormatException>().With.Message.Contains("41 to 79"));
        });
    }

    [Test]
    public void A_file_that_only_starts_like_a_dms_is_not_judged_as_a_boot_block()
    {
        byte[] broken = [.. "DMS!"u8, .. new byte[5000]];

        Assert.That(() => Scan(Save("a.dms", broken)), Throws.TypeOf<AdfFormatException>());
        Assert.That(Scan(Save("a.lha", TestArchive.Make(("a", broken)))).Files!.Packed, Is.EqualTo(1));
    }

    [Test]
    public void A_file_packed_by_PowerPacker_is_unpacked_and_checked()
    {
        byte[] bad = TestArchive.MakePowerPacked("a BAD thing"u8.ToArray());
        Assert.That(new DiskScannerTests.WordLibrary().CheckFile(bad).IsVirus, Is.False, "the word must not show in the packed file");
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk =>
        {
            disk.WriteFile("/Bad", bad);
            disk.WriteFile("/Fine", TestArchive.MakePowerPacked("fine"u8.ToArray()));
            disk.WriteFile("/Archive", TestArchive.MakePowerPacked(TestArchive.Make(("Deep", "BAD"u8.ToArray()))));
            disk.WriteFile("/Text", "PP20 is how such a file starts"u8.ToArray());
        }));

        DiskScanResult result = Scan(path);

        Assert.Multiple(() =>
        {
            Assert.That(result.Files!.Infected, Has.Count.EqualTo(2));
            Assert.That(Found(result, "/Bad").State, Is.EqualTo(ScannedFileState.Infected));
            Assert.That(Found(result, "/Bad").Size, Is.EqualTo(bad.Length));
            Assert.That(Found(result, "/Bad").IsUnpacked, Is.True);
            Assert.That(Found(result, "/Fine").State, Is.EqualTo(ScannedFileState.NoVirus));
            Assert.That(Found(result, "/Archive/Deep").State, Is.EqualTo(ScannedFileState.Infected));
            Assert.That(Found(result, "/Text").State, Is.EqualTo(ScannedFileState.Packed), "it cannot be unpacked");
            Assert.That(result.Files.Unpacked, Is.EqualTo(3));
            Assert.That(result.NeedsFileRepair, Is.False, "a packed file is only read");
            Assert.That(Text(result), Does.Contain("Unpacked    : 3 files are packed by PowerPacker"));
        });
    }

    [Test]
    public void A_file_packed_by_Rob_Northens_program_is_unpacked_and_checked()
    {
        // A byte of bits comes after the first six bytes, so it parts the word.
        byte[] bad = TestArchive.MakeRobNorthenPacked("some BAD thing"u8.ToArray());
        Assert.That(new DiskScannerTests.WordLibrary().CheckFile(bad).IsVirus, Is.False, "the word must not show in the packed file");
        byte[] broken = (byte[])bad.Clone();
        broken[^3]++;
        string path = Save("disk.adf", DiskScannerTests.Floppy(disk =>
        {
            disk.WriteFile("/Bad", bad);
            disk.WriteFile("/Broken", broken);
            disk.WriteFile("/Fine", TestArchive.MakeRobNorthenPacked("fine"u8.ToArray()));
        }));

        DiskScanResult result = Scan(path);

        Assert.Multiple(() =>
        {
            Assert.That(Found(result, "/Bad").State, Is.EqualTo(ScannedFileState.Infected));
            Assert.That(Found(result, "/Bad").IsUnpacked, Is.True);
            Assert.That(Found(result, "/Fine").State, Is.EqualTo(ScannedFileState.NoVirus));
            Assert.That(Found(result, "/Broken").State, Is.EqualTo(ScannedFileState.Packed), "it cannot be unpacked");
            Assert.That(result.Files!.Unpacked, Is.EqualTo(2));
            Assert.That(result.NeedsFileRepair, Is.False, "a packed file is only read");
            Assert.That(Text(result), Does.Contain("Unpacked    : 2 files are packed by PowerPacker or Rob Northen's program"));
        });
    }

    // The disks of some games begin with such a file. What is behind it must not be left out.
    [Test]
    public void A_floppy_that_begins_with_a_packed_file_stays_a_floppy()
    {
        byte[] floppy = new byte[AdfImage.DoubleDensitySize];
        TestArchive.MakeRobNorthenPacked("first file"u8.ToArray()).CopyTo(floppy, 0);

        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("Disk.1", floppy))));

        Assert.That(Found(result, "/Disk.1").IsUnpacked, Is.False);
        Assert.That(result.Files!.Unpacked, Is.Zero);
    }

    // They cannot be opened, so the report has to say that they are there.
    [TestCase("PX20", 0, ScannedFileState.Packed)]
    [TestCase("RNC", 1, ScannedFileState.Packed)]
    [TestCase("RNC", 2, ScannedFileState.Packed)]
    [TestCase("RNC", 0, ScannedFileState.NoVirus)]
    [TestCase("IMP!", 0, ScannedFileState.Packed)]
    [TestCase("XPKF", 0, ScannedFileState.Packed)]
    public void A_file_packed_in_another_way_is_counted(string start, byte next, ScannedFileState expected)
    {
        byte[] content = new byte[40];
        System.Text.Encoding.ASCII.GetBytes(start, content);
        content[start.Length] = next;

        DiskScanResult result = Scan(Save("a.lha", TestArchive.Make(("Data", content))));

        Assert.That(Found(result, "/Data").State, Is.EqualTo(expected));
        Assert.That(result.Files!.Packed, Is.EqualTo(expected == ScannedFileState.Packed ? 1 : 0));
    }

    [Test]
    public void A_damaged_file_is_checked_and_reported()
    {
        byte[] disk = DiskScannerTests.Floppy(floppy =>
        {
            floppy.WriteFile("/Mixed", Content("BAD"));
            floppy.WriteFile("/Other", Content("fine"));
        });
        int mixed = HeaderOf(disk, "Mixed");
        int other = HeaderOf(disk, "Other");

        // The second data block; the numbers of the blocks stand in the header from offset 308 down.
        disk.AsSpan(other + 304, 4).CopyTo(disk.AsSpan(mixed + 304));
        FixSum(disk, mixed);
        string path = Save("disk.adf", disk);

        DiskScanResult result = Scan(path);
        FileRepairPlan plan = FileRepairer.Plan(path, new DiskScannerTests.WordLibrary());

        Assert.Multiple(() =>
        {
            Assert.That(result.Files!.FilesChecked, Is.EqualTo(2));
            Assert.That(result.Files.Infected[0].Path, Is.EqualTo("/Mixed"), "it is checked all the same");
            Assert.That(result.Files.NotChecked, Is.Empty);
            Assert.That(result.Files.Damaged, Has.Count.EqualTo(1));
            Assert.That(result.Files.Damaged[0], Does.Contain("/Mixed").And.Contain("belong to another file"));
            Assert.That(Found(result, "/Mixed").Damage, Is.Not.Empty);
            Assert.That(Found(result, "/Other").Damage, Is.Empty);
            Assert.That(Text(result), Does.Contain("1 damaged").And.Contain("Damaged     : /Mixed"));
            Assert.That(plan.Items[0].Step, Is.EqualTo(FileRepairStep.Leave));
            Assert.That(plan.Items[0].Note, Does.Contain("damaged"));
        });

        using DiskBrowser browser = DiskBrowser.Open(path);
        Assert.That(browser.Read("/Mixed").Damage, Does.Contain("another file"));
        CopyResult copied = DiskCopy.Plan(browser, browser.List("/"), Path.Combine(_folder, "out")).Run(replace: false, withInfected: true);
        Assert.That(copied.Files, Is.EqualTo(2));
        Assert.That(copied.Damaged, Has.Count.EqualTo(1));
        Assert.That(copied.Damaged[0], Does.StartWith("/Mixed"));
    }

    private static byte[] Content(string word)
    {
        byte[] content = new byte[1000];
        System.Text.Encoding.ASCII.GetBytes(word).CopyTo(content, 0);
        return content;
    }

    // The header of a file has its name, with the length before it, at offset 432.
    private static int HeaderOf(byte[] disk, string name)
    {
        for (int at = 0; at < disk.Length; at += 512)
        {
            if (disk[at + 432] == name.Length && System.Text.Encoding.Latin1.GetString(disk, at + 433, name.Length) == name)
            {
                return at;
            }
        }

        throw new InvalidOperationException("There is no file " + name.ToString(CultureInfo.InvariantCulture));
    }

    private static void FixSum(byte[] disk, int block)
    {
        uint sum = 0;
        BinaryPrimitives.WriteUInt32BigEndian(disk.AsSpan(block + 20), 0);
        for (int i = 0; i < 512; i += 4)
        {
            sum += BinaryPrimitives.ReadUInt32BigEndian(disk.AsSpan(block + i));
        }

        BinaryPrimitives.WriteUInt32BigEndian(disk.AsSpan(block + 20), 0 - sum);
    }

    private static ScannedFile Found(DiskScanResult result, string path)
    {
        for (int i = 0; i < result.Files!.All.Count; i++)
        {
            if (result.Files.All[i].Path == path)
            {
                return result.Files.All[i];
            }
        }

        throw new InvalidOperationException(path + " was not met");
    }

    private static DiskScanResult Scan(string path) => new DiskScanner(new DiskScannerTests.WordLibrary()).ScanFile(path);

    private static string Text(DiskScanResult result)
    {
        StringWriter text = new();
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
