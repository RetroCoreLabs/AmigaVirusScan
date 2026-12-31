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
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Walking the files of floppies and hard disks, and what a disk is called afterwards.
/// </summary>
[TestFixture]
public sealed class DiskScannerTests
{
    private string _folder = string.Empty;

    [SetUp]
    public void MakeFolder() => _folder = Directory.CreateTempSubdirectory("AmigaVirusScan-").FullName;

    [TearDown]
    public void RemoveFolder() => Directory.Delete(_folder, recursive: true);

    [Test]
    public void Every_file_of_a_floppy_is_checked_and_the_infected_one_is_named()
    {
        string path = Save("disk.adf", Floppy(disk =>
        {
            disk.CreateDirectory("/C");
            disk.CreateDirectory("/C/Deep");
            disk.WriteFile("/ReadMe", "hello"u8.ToArray());
            disk.WriteFile("/C/Dir", "a program with a BAD thing in it"u8.ToArray());
            disk.WriteFile("/C/Deep/Pack", "PP20 packed"u8.ToArray());
            disk.WriteFile("/Empty", []);
        }));
        byte[] before = File.ReadAllBytes(path);
        List<string> seen = [];

        DiskScanResult result = new DiskScanner(new WordLibrary()).ScanFile(path, (file, _) => seen.Add(file));

        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Virus));
        Assert.That(result.IsHardDisk, Is.False);
        Assert.That(result.NeedsBootRepair, Is.False, "the boot block is fine");
        Assert.That(result.Files!.FilesChecked, Is.EqualTo(4));
        Assert.That(result.Files.Packed, Is.EqualTo(1));
        Assert.That(result.Files.NotChecked, Is.Empty);
        Assert.That(result.Files.Infected, Has.Count.EqualTo(1));
        Assert.That(result.Files.Infected[0].Path, Is.EqualTo("/C/Dir"));
        Assert.That(result.Files.Infected[0].Check.Name, Is.EqualTo("Example Virus"));
        Assert.That(seen, Is.EquivalentTo(new[] { "/ReadMe", "/C/Dir", "/C/Deep/Pack", "/Empty" }));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before), "the image is not written to");
    }

    // The name is the one the Butonic virus gives its file; $9B would start a command in a terminal.
    [Test]
    public void A_name_nobody_can_see_is_written_out()
    {
        InfectedFile file = new("/\u00A0\u00A0\u00A0", 2916, default);
        Assert.Multiple(() =>
        {
            Assert.That(file.ShownPath, Is.EqualTo("/\\A0\\A0\\A0"));
            Assert.That(DiskReport.Visible("/C/a\u009Bb\u001B"), Is.EqualTo("/C/a\\9Bb\\1B"));
            Assert.That(DiskReport.Visible("/C/Dir"), Is.EqualTo("/C/Dir"));
        });
    }

    [Test]
    public void A_file_that_stops_the_library_is_listed_and_the_rest_is_checked()
    {
        string path = Save("disk.adf", Floppy(disk =>
        {
            disk.WriteFile("/One", "ERROR"u8.ToArray());
            disk.WriteFile("/Two", "BAD"u8.ToArray());
        }));

        FileScanResult files = new DiskScanner(new WordLibrary()).ScanFile(path).Files!;

        Assert.That(files.NotChecked, Is.EqualTo(new[] { "/One: the library stopped" }));
        Assert.That(files.Infected, Has.Count.EqualTo(1));
    }

    [Test]
    public void A_damaged_file_is_listed_and_the_rest_is_checked()
    {
        // An OFS data block starts with its type, 8, and carries a checksum; one changed byte in the
        // content makes it wrong.
        byte[] image = Floppy(disk =>
        {
            disk.WriteFile("/Broken", "FINDMEHERE"u8.ToArray());
            disk.WriteFile("/Good", "BAD"u8.ToArray());
        });
        int at = image.AsSpan().IndexOf("FINDMEHERE"u8);
        image[at] ^= 0xFF;

        FileScanResult files = new DiskScanner(new WordLibrary()).ScanFile(Save("disk.adf", image)).Files!;

        Assert.That(files.NotChecked, Has.Count.EqualTo(1));
        Assert.That(files.NotChecked[0], Does.StartWith("/Broken: "));
        Assert.That(files.Infected[0].Path, Is.EqualTo("/Good"));
    }

    // What the Saddam virus does to a data block: IRAK in front, the rest combined with the block's place on the disk.
    [Test]
    public void A_file_scrambled_by_the_Saddam_virus_is_checked_and_named_as_such()
    {
        byte[] image = Floppy(disk =>
        {
            disk.WriteFile("/Icon", "FINDMEHERE and a BAD thing"u8.ToArray());
            disk.WriteFile("/Plain", "fine"u8.ToArray());
        });
        Scramble(image, "FINDMEHERE"u8);
        string path = Save("disk.adf", image);

        FileScanResult files = new DiskScanner(new WordLibrary()).ScanFile(path).Files!;

        Assert.That(files.NotChecked, Is.Empty);
        Assert.That(files.FilesChecked, Is.EqualTo(2));
        Assert.That(files.Scrambled, Is.EqualTo(1));
        Assert.That(files.Infected[0].Path, Is.EqualTo("/Icon"), "a virus inside the scrambled file is found");
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(image), "the image is not written to");

        using StringWriter text = new();
        DiskReport.WriteFiles(text, new DiskScanner(new WordLibrary()).ScanFile(path));
        Assert.That(text.ToString(), Does.Contain("scrambled by the Saddam virus").And.Contain("Scrambled   : /Icon"));
    }

    [Test]
    public void A_scrambled_block_that_does_not_come_out_right_is_still_damaged()
    {
        byte[] image = Floppy(disk => disk.WriteFile("/Icon", "FINDMEHERE"u8.ToArray()));
        int block = Scramble(image, "FINDMEHERE"u8);
        image[block + 100] ^= 1;

        FileScanResult files = new DiskScanner(new WordLibrary()).ScanFile(Save("disk.adf", image)).Files!;

        Assert.That(files.Scrambled, Is.Zero);
        Assert.That(files.NotChecked, Has.Count.EqualTo(1));
    }

    [Test]
    public void Every_file_gets_a_result_of_its_own()
    {
        byte[] image = Floppy(disk =>
        {
            disk.CreateDirectory("/C");
            disk.WriteFile("/C/Dir", "BAD"u8.ToArray());
            disk.WriteFile("/Pack", "PP20 packed"u8.ToArray());
            disk.WriteFile("/ReadMe", "hello"u8.ToArray());
            disk.WriteFile("/Broken", "FINDMEHERE"u8.ToArray());
        });
        image[image.AsSpan().IndexOf("FINDMEHERE"u8)] ^= 0xFF;

        IReadOnlyList<ScannedFile> all = new DiskScanner(new WordLibrary()).ScanFile(Save("disk.adf", image)).Files!.All;

        List<string> lines = [];
        for (int i = 0; i < all.Count; i++)
        {
            lines.Add(all[i].Path + " " + all[i].Size + " " + all[i].State);
        }

        Assert.That(lines, Is.EquivalentTo(new[] { "/C/Dir 3 Infected", "/Pack 11 Packed", "/ReadMe 5 NoVirus", "/Broken 10 NotChecked" }));
    }

    [Test]
    public void A_folder_that_cannot_be_read_does_not_lose_the_others()
    {
        Save("b.adf", [1]);
        Directory.CreateDirectory(Path.Combine(_folder, "Sub"));
        File.WriteAllBytes(Path.Combine(_folder, "Sub", "a.adz"), [1]);
        File.WriteAllBytes(Path.Combine(_folder, "Sub", "readme.txt"), [1]);
        List<string> files = [];
        List<string> notRead = [];

        ImageFiles.AddFromFolder(Path.Combine(_folder, "Gone"), true, files, notRead);
        ImageFiles.AddFromFolder(_folder, true, files, notRead);

        Assert.That(files, Is.EqualTo(new[] { Path.Combine(_folder, "b.adf"), Path.Combine(_folder, "Sub", "a.adz") }));
        Assert.That(notRead, Has.Count.EqualTo(1));
        Assert.That(notRead[0], Does.Contain("Gone"));
    }

    [Test]
    public void A_hard_disk_is_found_by_its_content_and_has_no_boot_block_verdict()
    {
        byte[] image = HardDisk(disk => disk.WriteFile(Root(disk) + "/Virus", "BAD"u8.ToArray()));
        string path = Save("disk.hdf", image);

        DiskScanResult result = new DiskScanner(new WordLibrary()).ScanFile(path);

        Assert.That(result.IsHardDisk, Is.True);
        Assert.That(result.Boot, Is.Null);
        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Virus));
        Assert.That(result.Files!.Infected[0].Path, Does.EndWith("/Virus"));
    }

    // The partition starts with the mark of the Professional File System instead of AmigaDOS's own.
    [Test]
    public void A_partition_with_another_file_system_is_listed_as_not_checked()
    {
        AmigaHardDiskDriverProvider provider = new();
        byte[]? image = null;
        for (int i = 0; i < provider.BlankLayouts.Count && image is null; i++)
        {
            byte[] blank = provider.CreateBlank(provider.BlankLayouts[i].Id, new Dictionary<string, string>());
            image = blank.AsSpan(0, 4).SequenceEqual("RDSK"u8) ? blank : null;
        }

        Assert.That(image, Is.Not.Null, "RetroIO makes no hard disk with a partition table");
        int start = 512;
        while (!image.AsSpan(start, 3).SequenceEqual("DOS"u8))
        {
            start += 512;
        }

        "PFS"u8.CopyTo(image.AsSpan(start));

        DiskScanResult result = new DiskScanner(new WordLibrary()).ScanFile(Save("disk.hdf", image!));

        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.NotChecked));
        Assert.That(result.Files!.FilesChecked, Is.Zero);
        Assert.That(result.Files.NotChecked, Has.Count.EqualTo(1));
        Assert.That(result.Files.NotChecked[0], Does.StartWith("/DH0: this partition has a file system that cannot be read"));
    }

    // Sizes met in real collections: 81 and 82 cylinders, and one stray byte at the end.
    [TestCase(81 * 11264)]
    [TestCase(82 * 11264)]
    [TestCase(80 * 11264 + 1)]
    public void A_floppy_of_an_unusual_size_is_still_a_floppy(int size)
    {
        byte[] image = Floppy(disk => disk.WriteFile("/Virus", "BAD"u8.ToArray()));
        Array.Resize(ref image, size);

        DiskScanResult result = new DiskScanner(new WordLibrary()).ScanFile(Save("disk.adf", image));

        Assert.That(result.IsHardDisk, Is.False);
        Assert.That(result.Boot, Is.Not.Null);
        Assert.That(result.Files!.Infected[0].Path, Is.EqualTo("/Virus"));
    }

    [Test]
    public void Without_the_library_a_hard_disk_is_not_called_clean()
    {
        string path = Save("disk.hdf", HardDisk(_ => { }));

        DiskScanResult result = new DiskScanner(null).ScanFile(path);

        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.NotChecked));
        Assert.That(result.FilesNote, Is.EqualTo(DiskScanner.NoLibraryNote));
    }

    [Test]
    public void Switched_off_means_no_file_is_read()
    {
        string path = Save("disk.adf", Floppy(disk => disk.WriteFile("/Bad", "BAD"u8.ToArray())));

        DiskScanResult result = new DiskScanner(new WordLibrary(), checkFiles: false).ScanFile(path);

        Assert.That(result.Files, Is.Null);
        Assert.That(result.FilesNote, Is.EqualTo(DiskScanner.SwitchedOffNote));
        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.NoVirus));
    }

    [Test]
    public void A_floppy_without_a_file_system_still_gets_its_boot_block_checked()
    {
        string path = Save("game.adf", TestBlocks.DiskImage(TestBlocks.Bootable(TestBlocks.VirusLikeCode)));

        DiskScanResult result = new DiskScanner(new WordLibrary()).ScanFile(path);

        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.Suspicious));
        Assert.That(result.Files, Is.Null);
        Assert.That(result.FilesNote, Does.Contain("no AmigaDOS file system"));
    }

    [Test]
    public void The_library_s_view_of_a_boot_block_is_a_remark_and_not_the_verdict()
    {
        string path = Save("disk.adf", TestBlocks.DiskImage(TestBlocks.Bootable("BAD boot"u8)));

        DiskScanResult result = new DiskScanner(new WordLibrary()).ScanFile(path);

        Assert.That(result.SecondOpinion, Is.EqualTo("Example Virus"));
        Assert.That(result.Boot!.Verdict, Is.EqualTo(ScanVerdict.Unknown));
        Assert.That(result.Verdict, Is.EqualTo(DiskVerdict.NoVirus));
    }

    [Test]
    public void A_file_called_hdf_that_is_no_amiga_disk_says_so()
        => Assert.That(() => new DiskScanner(null).ScanFile(Save("x.hdf", new byte[100_000])), Throws.TypeOf<AdfFormatException>().With.Message.Contains("hard disk"));

    // -------------------------------------------------------------------------------- the package

    [Test]
    public void Another_file_than_the_tested_package_is_refused_and_not_kept()
    {
        using HttpClient client = new(new Answer("something else"u8.ToArray()));

        Assert.That(async () => await XvsPackage.DownloadAsync(_folder, client), Throws.TypeOf<VirusLibraryException>().With.Message.Contains("33.49"));
        Assert.That(Directory.GetFiles(_folder), Is.Empty);
        Assert.That(XvsPackage.IsIn(_folder), Is.False);
    }

    [Test]
    public void A_download_that_fails_says_where_from()
    {
        using HttpClient client = new(new Answer(null));

        Assert.That(async () => await XvsPackage.DownloadAsync(_folder, client), Throws.TypeOf<VirusLibraryException>().With.Message.Contains("aminet.net"));
    }

    [Test]
    public void Opening_a_folder_without_the_package_says_it_is_not_downloaded()
        => Assert.That(() => XvsPackage.Open(_folder), Throws.TypeOf<VirusLibraryException>().With.Message.Contains("not downloaded"));

    // -------------------------------------------------------------------------------- helpers

    // Scrambles the block that holds a text, and gives its place.
    internal static int Scramble(byte[] image, ReadOnlySpan<byte> text)
    {
        int block = image.AsSpan().IndexOf(text) / 512 * 512;
        Assert.That(BinaryPrimitives.ReadUInt32BigEndian(image.AsSpan(block)), Is.EqualTo(8), "a data block of the Old File System");
        "IRAK"u8.CopyTo(image.AsSpan(block));
        for (int i = 4; i < 512; i += 4)
        {
            Span<byte> word = image.AsSpan(block + i, 4);
            BinaryPrimitives.WriteUInt32BigEndian(word, BinaryPrimitives.ReadUInt32BigEndian(word) ^ (uint)block);
        }

        return block;
    }

    internal delegate void Fill(IFileSystemDriver disk);

    internal static byte[] Floppy(Fill fill)
    {
        AmigaFloppyDriverProvider provider = new();
        MemoryStream stream = Expandable(provider.CreateBlank("amiga-880k", new Dictionary<string, string> { ["diskName"] = "Test" }));
        using (AmigaFloppyDriver disk = new())
        {
            disk.Mount(stream, readOnly: false);
            fill(disk);
        }

        return stream.ToArray();
    }

    // The files of a new hard disk are on the first level, or in its first partition.
    internal static string Root(IFileSystemDriver disk)
    {
        DirectoryEntry[] entries = disk.ListDirectory("/");
        return entries.Length > 0 && entries[0].Metadata.IsDirectory ? "/" + entries[0].Name : string.Empty;
    }

    internal static byte[] HardDisk(Fill fill)
    {
        AmigaHardDiskDriverProvider provider = new();
        BlankImageLayout layout = provider.BlankLayouts[0];
        MemoryStream stream = Expandable(provider.CreateBlank(layout.Id, new Dictionary<string, string>()));
        using (AmigaHardDiskDriver disk = new())
        {
            disk.Mount(stream, readOnly: false);
            fill(disk);
        }

        return stream.ToArray();
    }

    private static MemoryStream Expandable(byte[] content)
    {
        MemoryStream stream = new();
        stream.Write(content);
        stream.Position = 0;
        return stream;
    }

    private string Save(string name, byte[] content)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    // Calls everything with the word BAD in it a virus.
    internal sealed class WordLibrary : IVirusLibrary
    {
        public string Version => "words";

        public int LargestFile => 1_000_000;

        public FileCheck CheckFile(ReadOnlySpan<byte> content)
        {
            if (content.StartsWith("ERROR"u8))
            {
                throw new VirusLibraryException("the library stopped");
            }

            // A file that is a virus as a whole; the rest of the line is its name.
            if (content.StartsWith("VIRUS:"u8))
            {
                return new FileCheck(AmigaFileKind.FileVirus, System.Text.Encoding.ASCII.GetString(content[6..]).Split('\n')[0]);
            }

            return Holds(content) ? new FileCheck(AmigaFileKind.LinkVirus, "Example Virus") : new FileCheck(AmigaFileKind.Data, "Data file");
        }

        // The real library does not look through an archive or a disk image either: it checks a file as it is.
        private static bool Holds(ReadOnlySpan<byte> content)
            => content.Length < AdfImage.DoubleDensitySize && !AmigaDisk.IsArchive(content) && content.IndexOf("BAD"u8) >= 0;

        // The word is taken out, which leaves a clean file.
        public FileRepair RepairFile(ReadOnlySpan<byte> content)
        {
            int at = content.IndexOf("BAD"u8);
            return at < 0
                ? new FileRepair(null, "Data file", "There is no virus in it.")
                : new FileRepair([.. content[..at], .. content[(at + 3)..]], "Example Virus", string.Empty);
        }

        public BootCheck CheckBootBlock(ReadOnlySpan<byte> block) => new(block.IndexOf("BAD"u8) >= 0, "Example Virus");
    }

    private sealed class Answer(byte[]? content) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
            => Task.FromResult(content is null
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content) });
    }
}
