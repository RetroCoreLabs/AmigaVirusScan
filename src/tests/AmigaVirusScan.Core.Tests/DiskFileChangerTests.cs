//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using AmigaVirusScan.Core;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Renaming and deleting files on disk images, and the log of changes.
/// </summary>
[TestFixture]
public sealed class DiskFileChangerTests
{
    private string _folder = string.Empty;

    [SetUp]
    public void CreateFolder()
    {
        _folder = Path.Combine(Path.GetTempPath(), "AmigaVirusScan.ChangerTests." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_folder);
    }

    [TearDown]
    public void RemoveFolder() => Directory.Delete(_folder, recursive: true);

    [Test]
    public void A_file_gets_another_name_and_the_first_image_is_kept_once([Values] bool hardDisk)
    {
        string path = Write(hardDisk, out string root);
        byte[] old = File.ReadAllBytes(path);

        DiskChangeResult first = DiskFileChanger.Rename(path, root + "/C/List", "Liste", []);
        DiskChangeResult second = DiskFileChanger.Rename(path, root + "/C/Liste", "LISTE", first.Fingerprint);

        Assert.That(first.BackupPath, Is.EqualTo(path + DiskFileChanger.BackupSuffix));
        Assert.That(File.ReadAllBytes(first.BackupPath!), Is.EqualTo(old));
        Assert.That(second.BackupPath, Is.Null, "the image from before the first change is kept already");
        Assert.That(Names(path, root + "/C"), Is.EquivalentTo(new[] { "LISTE", "Dir" }));
        Assert.That(Read(path, root + "/C/LISTE"), Is.EqualTo("list"));

        // Another program changed the image: what it was then is not kept yet.
        FileStream other = File.Open(path, FileMode.Open);
        other.Position = other.Length - 1;
        int last = other.ReadByte();
        other.Position--;
        other.WriteByte((byte)(last ^ 1));
        other.Dispose();
        Assert.That(DiskFileChanger.Rename(path, root + "/ReadMe", "Read me", second.Fingerprint).BackupPath, Is.EqualTo(path + DiskFileChanger.BackupSuffix + ".1"));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(3), "nothing else is left behind");
    }

    [Test]
    public void Files_are_deleted_also_a_protected_one_and_nothing_else([Values] bool hardDisk)
    {
        string path = Write(hardDisk, out string root);

        DiskFileChanger.Delete(path, [root + "/C/List", root + "/ReadMe"], []);

        Assert.That(Names(path, root + "/C"), Is.EqualTo(new[] { "Dir" }));
        Assert.That(Names(path, root.Length == 0 ? "/" : root), Is.EqualTo(new[] { "C" }));
        Assert.That(Read(path, root + "/C/Dir"), Is.EqualTo("dir"));
    }

    [TestCase("")]
    [TestCase("a/b")]
    [TestCase("DF0:a")]
    [TestCase("List")]
    [TestCase("1234567890123456789012345678901")]
    [TestCase("\u20AC")]
    [TestCase("DIR")]
    public void A_name_that_cannot_be_used_changes_nothing(string name)
    {
        string path = Write(hardDisk: false, out _);
        byte[] old = File.ReadAllBytes(path);

        Assert.That(() => DiskFileChanger.Rename(path, "/C/List", name, []), Throws.InstanceOf<RepairException>().Or.InstanceOf<IOException>());

        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1));
    }

    [Test]
    public void A_scrambled_file_can_be_renamed_and_deleted_and_stays_scrambled_until_then()
    {
        byte[] image = DiskScannerTests.Floppy(disk =>
        {
            disk.WriteFile("/Icon", "FINDMEHERE"u8.ToArray());
            disk.WriteFile("/Fine", "fine"u8.ToArray());
        });
        DiskScannerTests.Scramble(image, "FINDMEHERE"u8);
        string path = Path.Combine(_folder, "disk.adf");
        File.WriteAllBytes(path, image);

        DiskFileChanger.Rename(path, "/Icon", "Picture", []);
        FileScanResult files = new DiskScanner(new DiskScannerTests.WordLibrary()).ScanFile(path).Files!;
        Assert.That(files.Scrambled, Is.EqualTo(1));
        Assert.That(files.NotChecked, Is.Empty);

        DiskFileChanger.Delete(path, ["/Picture"], []);
        Assert.That(Names(path, "/"), Is.EqualTo(new[] { "Fine" }));
    }

    [Test]
    public void The_log_gives_the_newest_entry_first_and_keeps_the_old_ones()
    {
        ChangeLog log = new(Path.Combine(_folder, "Logs"));
        Assert.That(log.Read(), Is.Empty);
        Assert.That(Directory.Exists(Path.Combine(_folder, "Logs")), Is.False, "nothing is made before there is something to say");

        log.Add("one.adf", ["/a: deleted.", "/b: deleted."]);
        new ChangeLog(Path.Combine(_folder, "Logs")).Add("two.adf", ["/c: renamed to d."]);

        IReadOnlyList<string> entries = log.Read();
        Assert.That(entries, Has.Count.EqualTo(2));
        Assert.That(entries[0], Does.Contain("two.adf").And.EndsWith("    /c: renamed to d."));
        Assert.That(entries[1], Does.Match("^\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d  ").And.Contain("/a: deleted.").And.Contain("/b: deleted."));
    }

    // For a collection of real floppies: name its folder in AMIGAVIRUSSCAN_SAMPLES. On copies of some of them a file is
    // renamed and then deleted, for at most 40 seconds. The images themselves are only read.
    [Test]
    public void On_copies_of_real_floppies_a_file_is_renamed_and_deleted()
    {
        string? samples = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_SAMPLES");
        if (string.IsNullOrEmpty(samples))
        {
            Assert.Ignore("AMIGAVIRUSSCAN_SAMPLES is not set");
            return;
        }

        string[] images = Directory.GetFiles(samples, "*.adf", SearchOption.AllDirectories);
        long end = Environment.TickCount64 + 40_000;
        int done = 0;
        int refused = 0;
        List<string> wrong = [];
        for (int i = 0; i < images.Length && Environment.TickCount64 < end; i += 7)
        {
            string copy = Path.Combine(_folder, "copy.adf");
            File.Copy(images[i], copy, overwrite: true);
            File.SetAttributes(copy, FileAttributes.Normal);
            string? file = FirstFile(copy);
            if (file is null)
            {
                continue;
            }

            byte[] old = File.ReadAllBytes(copy);
            try
            {
                string folder = file.Substring(0, file.LastIndexOf('/') + 1);
                DiskChangeResult first = DiskFileChanger.Rename(copy, file, "Renamed here", []);
                DiskFileChanger.Delete(copy, [folder + "Renamed here"], first.Fingerprint);
                if (Names(copy, folder.Length == 1 ? "/" : folder.TrimEnd('/')).Contains("Renamed here") || !File.ReadAllBytes(first.BackupPath!).AsSpan().SequenceEqual(old))
                {
                    wrong.Add(images[i]);
                }

                File.Delete(first.BackupPath!);
                done++;
            }
            catch (Exception error) when (error is RepairException or IOException)
            {
                refused++;
                TestContext.Out.WriteLine("refused: " + Path.GetFileName(images[i]) + " " + DiskReport.Visible(file) + ": " + error.Message);
                if (Directory.GetFiles(_folder).Length != 1)
                {
                    wrong.Add(images[i] + " left files behind");
                }
            }
        }

        TestContext.Out.WriteLine(done + " floppies changed, " + refused + " refused");
        Assert.That(wrong, Is.Empty);
        Assert.That(done, Is.GreaterThan(0));
    }

    // The first file of the disk; null when it has none, or no file system.
    private static string? FirstFile(string path)
    {
        try
        {
            using DiskBrowser disk = DiskBrowser.Open(path);
            Stack<string> folders = new();
            folders.Push("/");
            while (folders.TryPop(out string? folder))
            {
                IReadOnlyList<DiskItem> items = disk.List(folder);
                for (int i = 0; i < items.Count; i++)
                {
                    if (items[i].IsFolder && !items[i].IsLink)
                    {
                        folders.Push(items[i].Path);
                    }
                    else if (!items[i].IsFolder && !items[i].IsLink && items[i].WhyNot is null)
                    {
                        return items[i].Path;
                    }
                }
            }
        }
        catch (Exception error) when (error is IOException or InvalidDataException or AdfFormatException or RepairException)
        {
            // Many games have no file system at all.
        }

        return null;
    }

    // C with List and Dir, and a protected ReadMe.
    private string Write(bool hardDisk, out string root)
    {
        string top = string.Empty;
        DiskScannerTests.Fill fill = disk =>
        {
            top = DiskScannerTests.Root(disk);
            disk.CreateDirectory(top + "/C");
            disk.WriteFile(top + "/C/List", "list"u8.ToArray());
            disk.WriteFile(top + "/C/Dir", "dir"u8.ToArray());
            disk.WriteFile(top + "/ReadMe", "read"u8.ToArray());
            ((IExtendedAttributeSupport)disk).SetFileProperties(top + "/ReadMe", new Dictionary<string, object> { [AmigaFloppyDriver.DeleteKey] = false });
        };
        byte[] image = hardDisk ? DiskScannerTests.HardDisk(fill) : DiskScannerTests.Floppy(fill);
        root = top;
        string path = Path.Combine(_folder, hardDisk ? "disk.hdf" : "disk.adf");
        File.WriteAllBytes(path, image);
        return path;
    }

    private static List<string> Names(string path, string folder)
    {
        using DiskBrowser disk = DiskBrowser.Open(path);
        IReadOnlyList<DiskItem> items = disk.List(folder);
        List<string> names = [];
        for (int i = 0; i < items.Count; i++)
        {
            names.Add(items[i].Name);
        }

        return names;
    }

    private static string Read(string path, string file)
    {
        using DiskBrowser disk = DiskBrowser.Open(path);
        return Encoding.ASCII.GetString(disk.Read(file).Bytes);
    }
}
