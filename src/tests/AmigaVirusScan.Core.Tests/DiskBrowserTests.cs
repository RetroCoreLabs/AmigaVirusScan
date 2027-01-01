//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Listing, reading and copying the files of a disk image.
/// </summary>
[TestFixture]
public sealed class DiskBrowserTests
{
    private static readonly DateTime s_date = new(1991, 5, 17, 13, 45, 30);

    private string _folder = string.Empty;

    [SetUp]
    public void MakeFolder() => _folder = Directory.CreateTempSubdirectory("AmigaVirusScan-").FullName;

    [TearDown]
    public void RemoveFolder() => Directory.Delete(_folder, recursive: true);

    [Test]
    public void A_folder_lists_folders_first_with_size_date_letters_and_comment()
    {
        using DiskBrowser disk = Open(floppy =>
        {
            ((AmigaFloppyDriver)floppy).WriteFileWithProperties("/b.txt", "hello"u8.ToArray(), new Dictionary<string, object>
            {
                [AmigaFloppyDriver.CommentKey] = "Read this first",
                [AmigaFloppyDriver.DateKey] = s_date,
                [AmigaFloppyDriver.WriteKey] = false,
            });
            floppy.WriteFile("/A file", new byte[600]);
            floppy.CreateDirectory("/Zoo");
        });

        IReadOnlyList<DiskItem> items = disk.List("/");

        Assert.That(Names(items), Is.EqualTo(new[] { "Zoo", "A file", "b.txt" }));
        Assert.Multiple(() =>
        {
            Assert.That(items[0].IsFolder, Is.True);
            Assert.That(items[1].Size, Is.EqualTo(600));
            Assert.That(items[2].Path, Is.EqualTo("/b.txt"));
            Assert.That(items[2].Size, Is.EqualTo(5));
            Assert.That(items[2].Changed, Is.EqualTo(s_date));
            Assert.That(items[2].Comment, Is.EqualTo("Read this first"));
            Assert.That(items[2].Protection, Is.EqualTo("----r-ed"));
        });
    }

    [Test]
    public void A_hard_disk_lists_its_partitions_and_their_files()
    {
        AmigaHardDiskDriverProvider provider = new();
        using MemoryStream stream = new();
        stream.Write(provider.CreateBlank(provider.BlankLayouts[0].Id, new Dictionary<string, string>()));
        stream.Position = 0;
        string root;
        using (AmigaHardDiskDriver driver = new())
        {
            driver.Mount(stream, readOnly: false);
            DirectoryEntry[] top = driver.ListDirectory("/");
            root = top.Length > 0 && top[0].Metadata.IsDirectory ? "/" + top[0].Name : string.Empty;
            driver.CreateDirectory(root + "/S");
            driver.WriteFile(root + "/S/Startup-Sequence", "loadwb"u8.ToArray());
        }

        string path = Path.Combine(_folder, "disk.hdf");
        File.WriteAllBytes(path, stream.ToArray());
        using DiskBrowser disk = DiskBrowser.Open(path);

        Assert.That(disk.IsHardDisk, Is.True);
        Assert.That(Names(disk.List(root + "/S")), Is.EqualTo(new[] { "Startup-Sequence" }));
        Assert.That(disk.Read(root + "/S/Startup-Sequence").Bytes, Is.EqualTo("loadwb"u8.ToArray()));
        DiskCopy copy = DiskCopy.Plan(disk, disk.List("/"), Out);
        Assert.That(copy.Files, Is.EqualTo(1));
        Assert.That(copy.Run(false, false).Problems, Is.Empty);
        Assert.That(File.ReadAllText(Path.Combine(Out, root.TrimStart('/'), "S", "Startup-Sequence")), Is.EqualTo("loadwb"));
    }

    [Test]
    public void A_disk_without_files_says_why()
    {
        string path = Path.Combine(_folder, "game.adf");
        File.WriteAllBytes(path, new byte[AdfImage.DoubleDensitySize]);

        Assert.That(() => DiskBrowser.Open(path), Throws.TypeOf<AdfFormatException>().With.Message.Contains("no AmigaDOS file system"));
    }

    [Test]
    public void Copying_a_folder_keeps_content_and_dates_and_leaves_the_image_alone()
    {
        using DiskBrowser disk = Open(floppy =>
        {
            floppy.CreateDirectory("/Work");
            floppy.CreateDirectory("/Work/Empty");
            Dictionary<string, object> dated = new() { [AmigaFloppyDriver.DateKey] = s_date };
            ((AmigaFloppyDriver)floppy).WriteFileWithProperties("/Work/Note", "caf\u00E9"u8.ToArray(), dated);
            ((AmigaFloppyDriver)floppy).SetFileProperties("/Work", dated);
            floppy.WriteFile("/Other", "not this"u8.ToArray());
        });
        byte[] before = File.ReadAllBytes(disk.Path);

        DiskCopy copy = DiskCopy.Plan(disk, [disk.List("/")[0]], Out);
        CopyResult result = copy.Run(replace: false, withInfected: false);

        Assert.Multiple(() =>
        {
            Assert.That(result.Problems, Is.Empty);
            Assert.That(result.Files, Is.EqualTo(1));
            Assert.That(File.ReadAllBytes(Path.Combine(Out, "Work", "Note")), Is.EqualTo("caf\u00E9"u8.ToArray()));
            Assert.That(File.GetLastWriteTime(Path.Combine(Out, "Work", "Note")), Is.EqualTo(s_date));
            Assert.That(Directory.GetLastWriteTime(Path.Combine(Out, "Work")), Is.EqualTo(s_date));
            Assert.That(Directory.Exists(Path.Combine(Out, "Work", "Empty")), Is.True);
            Assert.That(File.Exists(Path.Combine(Out, "Other")), Is.False);
            Assert.That(Directory.GetFiles(Out, "*.part", SearchOption.AllDirectories), Is.Empty);
            Assert.That(File.ReadAllBytes(disk.Path), Is.EqualTo(before));
        });
    }

    [Test]
    public void A_file_the_PC_has_already_is_replaced_only_when_told_to()
    {
        using DiskBrowser disk = Open(floppy =>
        {
            floppy.WriteFile("/New", "new"u8.ToArray());
            floppy.WriteFile("/Same", "from the Amiga"u8.ToArray());
        });
        Directory.CreateDirectory(Out);

        // On Linux "same" and "Same" are two files.
        string there = Path.Combine(Out, OperatingSystem.IsLinux() ? "Same" : "same");
        File.WriteAllText(there, "mine");

        DiskCopy copy = DiskCopy.Plan(disk, disk.List("/"), Out);
        Assert.That(copy.Existing, Is.EqualTo(1));
        CopyResult result = copy.Run(replace: false, withInfected: false);
        Assert.That((result.Files, result.LeftOut), Is.EqualTo((1, 1)));
        Assert.That(File.ReadAllText(there), Is.EqualTo("mine"));

        Assert.That(DiskCopy.Plan(disk, disk.List("/"), Out).Run(replace: true, withInfected: false).Files, Is.EqualTo(2));
        Assert.That(File.ReadAllText(there), Is.EqualTo("from the Amiga"));
    }

    // Nobody was asked about this one, so it must not be replaced.
    [Test]
    public void A_file_that_comes_after_the_plan_is_not_replaced()
    {
        using DiskBrowser disk = Open(floppy => floppy.WriteFile("/Late", "from the Amiga"u8.ToArray()));
        DiskCopy copy = DiskCopy.Plan(disk, disk.List("/"), Out);
        Directory.CreateDirectory(Out);
        File.WriteAllText(Path.Combine(Out, "Late"), "mine");

        CopyResult result = copy.Run(replace: true, withInfected: false);

        Assert.That(result.Files, Is.Zero);
        Assert.That(result.Problems, Has.Count.EqualTo(1));
        Assert.That(File.ReadAllText(Path.Combine(Out, "Late")), Is.EqualTo("mine"));
        Assert.That(Directory.GetFiles(Out), Has.Length.EqualTo(1), "nothing half-written is left");
    }

    [Test]
    public void An_infected_file_is_copied_only_when_told_to()
    {
        using DiskBrowser disk = Open(floppy =>
        {
            floppy.WriteFile("/Bad", "BAD"u8.ToArray());
            floppy.WriteFile("/Good", "good"u8.ToArray());
        });
        static string? VirusOf(string path) => path == "/Bad" ? "Example Virus" : null;

        DiskCopy copy = DiskCopy.Plan(disk, disk.List("/"), Out, VirusOf);
        Assert.That(copy.Infected, Is.EqualTo(1));
        CopyResult result = copy.Run(replace: false, withInfected: false);
        Assert.That((result.Files, result.LeftOut), Is.EqualTo((1, 1)));
        Assert.That(File.Exists(Path.Combine(Out, "Bad")), Is.False);

        Assert.That(DiskCopy.Plan(disk, disk.List("/"), Out, VirusOf).Run(replace: true, withInfected: true).Files, Is.EqualTo(2));
        Assert.That(File.Exists(Path.Combine(Out, "Bad")), Is.True);
    }

    [Test]
    public void Names_that_become_the_same_on_the_PC_are_all_copied()
    {
        using DiskBrowser disk = Open(floppy =>
        {
            floppy.WriteFile("/a?.txt", "1"u8.ToArray());
            floppy.WriteFile("/a*.txt", "2"u8.ToArray());
        });

        CopyResult result = DiskCopy.Plan(disk, disk.List("/"), Out).Run(false, false);

        Assert.That((result.Files, result.Renamed.Count), Is.EqualTo((2, 2)));
        Assert.That(File.Exists(Path.Combine(Out, "a_.txt")) && File.Exists(Path.Combine(Out, "a_ (2).txt")), Is.True);
    }

    [Test]
    public void A_damaged_file_does_not_stop_the_others_and_is_named()
    {
        byte[] image = DiskScannerTests.Floppy(floppy =>
        {
            floppy.WriteFile("/Broken", "FINDMEHERE"u8.ToArray());
            floppy.WriteFile("/Good", "good"u8.ToArray());
        });
        image[image.AsSpan().IndexOf("FINDMEHERE"u8)] ^= 0xFF;
        using DiskBrowser disk = Open(image);

        CopyResult result = DiskCopy.Plan(disk, disk.List("/"), Out).Run(false, false);

        Assert.That(result.Files, Is.EqualTo(1));
        Assert.That(result.Problems, Has.Count.EqualTo(1));
        Assert.That(result.Problems[0], Does.StartWith("/Broken: "));
        Assert.That(Directory.GetFiles(Out), Has.Length.EqualTo(1));
    }

    [Test]
    public void A_file_scrambled_by_the_Saddam_virus_is_read_as_it_was()
    {
        byte[] image = DiskScannerTests.Floppy(floppy => floppy.WriteFile("/Icon", "FINDMEHERE"u8.ToArray()));
        DiskScannerTests.Scramble(image, "FINDMEHERE"u8);
        using DiskBrowser disk = Open(image);

        DiskContent content = disk.Read("/Icon");

        Assert.That(content.WasScrambled, Is.True);
        Assert.That(content.Bytes, Is.EqualTo("FINDMEHERE"u8.ToArray()));
        Assert.That(DiskCopy.Plan(disk, disk.List("/"), Out).Run(false, false).Scrambled, Is.EqualTo(1));
    }

    [Test]
    public void Copying_can_be_stopped()
    {
        using DiskBrowser disk = Open(floppy =>
        {
            floppy.WriteFile("/1", "1"u8.ToArray());
            floppy.WriteFile("/2", "2"u8.ToArray());
            floppy.WriteFile("/3", "3"u8.ToArray());
        });
        using CancellationTokenSource stop = new();

        CopyResult result = DiskCopy.Plan(disk, disk.List("/"), Out).Run(false, false, (_, number) =>
        {
            if (number == 2)
            {
                stop.Cancel();
            }
        }, stop.Token);

        Assert.That((result.WasStopped, result.Files), Is.EqualTo((true, 2)));
    }

    // The virus scanner of the PC holds a new file for a moment.
    [Test]
    public async Task A_target_that_is_held_for_a_moment_is_waited_for()
    {
        using DiskBrowser disk = Open(floppy => floppy.WriteFile("/Held", "new"u8.ToArray()));
        Directory.CreateDirectory(Out);
        string target = Path.Combine(Out, "Held");
        File.WriteAllText(target, "old");
        DiskCopy copy = DiskCopy.Plan(disk, disk.List("/"), Out);
        FileStream held = new(target, FileMode.Open, FileAccess.Read, FileShare.Read);
        using Timer release = new(_ => held.Dispose(), null, 150, Timeout.Infinite);

        CopyResult result = await Task.Run(() => copy.Run(replace: true, withInfected: false));

        Assert.That(result.Problems, Is.Empty);
        Assert.That(File.ReadAllText(target), Is.EqualTo("new"));
    }

    [TestCase("ReadMe", "ReadMe")]
    [TestCase("caf\u00E9.txt", "caf\u00E9.txt")]
    [TestCase("what?", "what_")]
    [TestCase("a:b\\c/d", "a_b_c_d")]
    [TestCase("..", "__")]
    [TestCase(".", "_")]
    [TestCase("Work. .", "Work___")]
    [TestCase("con", "con_")]
    [TestCase("CON.info", "CON_.info")]
    [TestCase("COM1", "COM1_")]
    [TestCase("COM10", "COM10")]
    [TestCase("Console", "Console")]
    [TestCase("a\u009Bb", "a_b")]
    [TestCase("", "_")]
    public void A_name_is_made_fit_for_Windows(string amiga, string pc)
    {
        Assert.That(PcFileName.From(amiga), Is.EqualTo(pc));
        string target = Path.GetFullPath(Path.Combine(_folder, PcFileName.From(amiga)));
        Assert.That(Path.GetDirectoryName(target), Is.EqualTo(_folder), "inside the chosen folder");
        File.WriteAllText(target, "x");
        Assert.That(Directory.GetFiles(_folder), Is.EqualTo(new[] { Path.Combine(_folder, pc) }), "Windows takes it as it is");
    }

    // Making a link needs extra rights on Windows.
    [Test]
    [Platform("Linux,MacOsX")]
    public void A_linked_folder_is_searched_but_not_one_that_leads_back()
    {
        string disks = Directory.CreateDirectory(Path.Combine(_folder, "Disks")).FullName;
        string other = Directory.CreateDirectory(Path.Combine(_folder, "Other")).FullName;
        File.WriteAllText(Path.Combine(disks, "a.adf"), "x");
        File.WriteAllText(Path.Combine(other, "b.adf"), "x");
        Directory.CreateSymbolicLink(Path.Combine(disks, "ToOther"), other);
        Directory.CreateSymbolicLink(Path.Combine(disks, "Back"), disks);
        List<string> files = [];
        List<string> notRead = [];

        ImageFiles.AddFromFolder(disks, true, files, notRead);

        Assert.That(files, Is.EqualTo(new[] { Path.Combine(disks, "a.adf"), Path.Combine(disks, "ToOther", "b.adf") }));
        Assert.That(notRead, Is.Empty);
    }

    [Test]
    public void Text_has_the_Amiga_letters_and_line_ends_and_no_colour_codes()
    {
        byte[] content = Encoding.Latin1.GetBytes("\u00C5ngstr\u00F6m\n\u001B[1;33mBold\u001B[0m \u009B32mgreen\r\na\tb\u0001\n\nlast");

        Assert.That(FileText.LooksLikeText(content), Is.True);
        Assert.That(FileText.Lines(content), Is.EqualTo(new[] { "\u00C5ngstr\u00F6m", "Bold green", "a       b.", string.Empty, "last" }));
        Assert.That(FileText.LooksLikeText([0, 0, 3, 0xF3, 0x41]), Is.False, "a program");
        Assert.That(FileText.LooksLikeText([]), Is.True);
        Assert.That(FileText.Lines([]), Is.Empty);
    }

    [Test]
    public void Hex_lines_are_made_when_asked_for()
    {
        byte[] content = new byte[40];
        "ABC"u8.CopyTo(content.AsSpan(32));

        IReadOnlyList<string> lines = FileText.HexLines(content);

        Assert.That(lines, Has.Count.EqualTo(3));
        Assert.That(lines[2], Is.EqualTo("000020  41 42 43 00 00 00 00 00                           ABC....."));
        Assert.That(lines, Is.InstanceOf<IList>(), "a list control then asks only for the lines on screen");
        Assert.That(((IList)lines).IndexOf(lines[2]), Is.EqualTo(2));
        Assert.That(FileText.HexLines([]), Is.Empty);
    }

    // Met on a real disk: two files of one name, apart from the capitals. An Amiga only ever opens the first; the second
    // can hold a virus all the same.
    [Test]
    public void Two_files_of_one_name_are_both_checked_shown_and_copied()
    {
        using DiskBrowser disk = Open(TwoOfOneName());

        IReadOnlyList<DiskItem> items = disk.List("/");
        Assert.That(items, Has.Count.EqualTo(2));
        DiskItem first = items[0].Name == "Alpha" ? items[0] : items[1];
        DiskItem second = items[0].Name == "Alpha" ? items[1] : items[0];
        Assert.That((first.Path, second.Name), Is.EqualTo(("/Alpha", "alpha")));
        Assert.That(second.Path, Does.Match(@"^/alpha\{\d+\}$"));
        Assert.That(disk.Read(first.Path).Bytes, Is.EqualTo("the right one"u8.ToArray()));
        Assert.That(disk.Read(second.Path).Bytes, Is.EqualTo("BAD"u8.ToArray()));

        CopyResult result = DiskCopy.Plan(disk, items, Out).Run(false, false);
        Assert.That((result.Files, result.Problems.Count), Is.EqualTo((2, 0)));
        Assert.That(Directory.GetFiles(Out), Has.Length.EqualTo(2), "neither is written over the other");

        FileScanResult files = new DiskScanner(new DiskScannerTests.WordLibrary()).ScanFile(disk.Path).Files!;
        Assert.That(files.FilesChecked, Is.EqualTo(2));
        Assert.That(files.NotChecked, Is.Empty);
        Assert.That(files.Infected[0].Path, Is.EqualTo(second.Path));
    }

    [Test]
    public void Of_two_files_of_one_name_either_can_be_deleted_or_renamed([Values] bool takeSecond, [Values] bool rename)
    {
        string path;
        string file;
        using (DiskBrowser disk = Open(TwoOfOneName()))
        {
            path = disk.Path;
            IReadOnlyList<DiskItem> items = disk.List("/");
            file = (items[0].Name == "Alpha") != takeSecond ? items[0].Path : items[1].Path;
        }

        if (rename)
        {
            DiskFileChanger.Rename(path, file, "Other", []);
        }
        else
        {
            DiskFileChanger.Delete(path, [file], []);
        }

        using DiskBrowser after = DiskBrowser.Open(path);
        IReadOnlyList<DiskItem> left = after.List("/");
        Assert.That(left, Has.Count.EqualTo(rename ? 2 : 1));
        Assert.That(left[0].Name, Is.EqualTo(takeSecond ? "Alpha" : "alpha"));
        Assert.That(after.Read(left[0].Path).Bytes, Is.EqualTo(takeSecond ? "the right one"u8.ToArray() : "BAD"u8.ToArray()));
        if (rename)
        {
            Assert.That(after.Read("/Other").Bytes, Is.EqualTo(takeSecond ? "BAD"u8.ToArray() : "the right one"u8.ToArray()));
        }
    }

    [Test]
    public void A_folder_with_a_damaged_place_is_checked_and_called_incomplete()
    {
        byte[] image = DiskScannerTests.Floppy(floppy =>
        {
            floppy.CreateDirectory("/C");
            floppy.WriteFile("/C/Gone", "fine"u8.ToArray());
            floppy.WriteFile("/C/Dir", "BAD"u8.ToArray());
            floppy.WriteFile("/Top", "fine"u8.ToArray());
        });
        image.AsSpan(image.AsSpan().IndexOf("\u0004Gone"u8) / 512 * 512, 512).Clear();
        using DiskBrowser disk = Open(image);

        Assert.That(disk.List("/C"), Has.Count.EqualTo(1));
        Assert.That(disk.DamageIn("/C"), Does.Contain("not every file"));
        Assert.That(disk.DamageIn("/"), Is.Empty);

        FileScanResult files = new DiskScanner(new DiskScannerTests.WordLibrary()).ScanFile(disk.Path).Files!;
        Assert.That(files.Infected[0].Path, Is.EqualTo("/C/Dir"));
        Assert.That(files.NotChecked, Has.Count.EqualTo(1));
        Assert.That(files.NotChecked[0], Does.StartWith("/C: not every file"));

        Assert.That(DiskCopy.Plan(disk, disk.List("/"), Out).Run(false, true).Problems, Has.Count.EqualTo(1));
        Assert.That(DiskCopy.Plan(disk, disk.List("/C"), Out).Run(false, true).Problems, Has.Count.EqualTo(1));
    }

    private static byte[] TwoOfOneName()
    {
        byte[] image = DiskScannerTests.Floppy(floppy =>
        {
            floppy.WriteFile("/Alpha", "the right one"u8.ToArray());
            floppy.WriteFile("/Gamma", "BAD"u8.ToArray());
        });
        Rename(image, "Gamma", "alpha");
        return image;
    }

    // Gives a file another name of the same length in its header block, and leaves it where the folder had it.
    private static void Rename(byte[] image, string from, string to)
    {
        int at = image.AsSpan().IndexOf(Encoding.Latin1.GetBytes((char)from.Length + from));
        Span<byte> header = image.AsSpan(at / 512 * 512, 512);
        Encoding.Latin1.GetBytes(to).CopyTo(image, at + 1);
        BinaryPrimitives.WriteUInt32BigEndian(header.Slice(20), 0);
        uint sum = 0;
        for (int i = 0; i < 512; i += 4)
        {
            sum += BinaryPrimitives.ReadUInt32BigEndian(header.Slice(i));
        }

        BinaryPrimitives.WriteUInt32BigEndian(header.Slice(20), 0 - sum);
    }

    // Set AMIGAVIRUSSCAN_SAMPLES to a folder with images: every folder is listed and every file read, nothing is written.
    [Test]
    [Explicit("Reads the disk images of a folder named by AMIGAVIRUSSCAN_SAMPLES")]
    public void Every_file_of_a_collection_can_be_listed_and_read()
    {
        string folder = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_SAMPLES") ?? throw new InvalidOperationException("AMIGAVIRUSSCAN_SAMPLES is not set");
        List<string> images = [];
        ImageFiles.AddFromFolder(folder, true, images, []);
        int opened = 0;
        int files = 0;
        int renamed = 0;
        SortedDictionary<string, int> problems = [];
        for (int i = 0; i < images.Count; i++)
        {
            try
            {
                using DiskBrowser disk = DiskBrowser.Open(images[i]);
                opened++;
                DiskCopy copy = DiskCopy.Plan(disk, disk.List("/"), Out);
                for (int f = 0; f < copy.Items.Count; f++)
                {
                    renamed += copy.Items[f].IsRenamed ? 1 : 0;
                    Assert.That(copy.Items[f].Source.WhyNot, Is.Null);
                    if (copy.Items[f].Source.IsFolder)
                    {
                        continue;
                    }

                    files++;
                    try
                    {
                        DiskContent content = disk.Read(copy.Items[f].Source.Path);
                        Assert.That(content.Bytes, Has.Length.EqualTo(copy.Items[f].Source.Size), images[i] + copy.Items[f].Source.Path);
                    }
                    catch (Exception error) when (error is IOException or InvalidDataException)
                    {
                        problems[error.GetType().Name] = problems.GetValueOrDefault(error.GetType().Name) + 1;
                    }
                }
            }
            catch (Exception error) when (error is AdfFormatException or IOException or InvalidDataException)
            {
                string why = error.GetType().Name + " on opening";
                problems[why] = problems.GetValueOrDefault(why) + 1;
            }
        }

        TestContext.Out.WriteLine(images.Count + " images, " + opened + " opened, " + files + " files, " + renamed + " names changed for Windows");
        TestContext.Out.WriteLine(string.Join(", ", problems));
        Assert.That(Directory.Exists(Out), Is.False, "nothing is written");
    }

    private string Out => Path.Combine(_folder, "out");

    private DiskBrowser Open(DiskScannerTests.Fill fill) => Open(DiskScannerTests.Floppy(fill));

    private DiskBrowser Open(byte[] image)
    {
        string path = Path.Combine(_folder, "disk.adf");
        File.WriteAllBytes(path, image);
        return DiskBrowser.Open(path);
    }

    private static List<string> Names(IReadOnlyList<DiskItem> items)
    {
        List<string> names = [];
        for (int i = 0; i < items.Count; i++)
        {
            names.Add(items[i].Name);
        }

        return names;
    }
}
