//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using AmigaVirusScan.Core;
using NUnit.Framework;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Cli.Tests;

[TestFixture]
public sealed class CliAppTests
{
    /// <summary>
    /// Boot code that does both things a virus does: <c>move.l #$7EC00,$2E(a6)</c> (sets
    /// CoolCapture), <c>move.l a0,-454(a6)</c> (overwrites the DoIO address), <c>rts</c>.
    /// </summary>
    private static readonly byte[] s_virusLikeCode =
    [
        0x2D, 0x7C, 0x00, 0x07, 0xEC, 0x00, 0x00, 0x2E,
        0x2D, 0x48, 0xFE, 0x3A,
        0x4E, 0x75,
    ];

    private string _folder = string.Empty;
    private StringWriter _out = new();
    private StringWriter _error = new();

    [SetUp]
    public void CreateFolder()
    {
        _folder = Path.Combine(Path.GetTempPath(), "AmigaVirusScan.CliTests." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_folder);
        _out = new StringWriter();
        _error = new StringWriter();
    }

    [TearDown]
    public void RemoveFolder()
    {
        _out.Dispose();
        _error.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    [Test]
    public void Scan_of_a_clean_disk_exits_0()
    {
        string path = WriteDisk("clean.adf", StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));

        int exit = Run("scan", path);

        Assert.That(exit, Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("CLEAN"));
    }

    [Test]
    public void Scan_of_a_suspicious_disk_exits_1_and_lists_what_the_code_does()
    {
        string path = WriteDisk("bad.adf", SuspiciousBlock());

        int exit = Run("scan", path);

        Assert.That(exit, Is.EqualTo(CliApp.ExitFound));
        Assert.That(_out.ToString(), Does.Contain("SUSPICIOUS"));
        Assert.That(_out.ToString(), Does.Contain("sets CoolCapture"));
    }

    [Test]
    public void Scan_of_a_folder_takes_image_files_only_and_the_misspelt_afd_ending_too()
    {
        WriteDisk("a.adf", StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));
        WriteDisk("b.afd", StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));
        File.WriteAllText(Path.Combine(_folder, "readme.txt"), "not a disk");

        int exit = Run("scan", _folder);

        Assert.That(exit, Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("2 image(s)"));
    }

    [Test]
    public void An_archive_in_a_folder_is_scanned_and_counted_and_repair_leaves_it_alone()
    {
        string path = Path.Combine(_folder, "game.lha");
        byte[] archive = TestFiles.TestArchive.Make(("Disk.1", Disk(SuspiciousBlock())));
        File.WriteAllBytes(path, archive);
        File.WriteAllBytes(Path.Combine(_folder, "other.lha"), TestFiles.TestArchive.Make(("a", [1])));

        Run("scan", _folder);
        Assert.That(_out.ToString(), Does.Contain("2 image(s)").And.Contain("2 archive(s) without a known virus or not checked"));

        Run("repair", path, "--boot-only", "--force");
        Assert.That(_out.ToString(), Does.Contain("LEFT ALONE").And.Contain("Archives are only read"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(archive));
    }

    [Test]
    public void Scan_goes_into_sub_folders_only_when_asked()
    {
        Directory.CreateDirectory(Path.Combine(_folder, "sub"));
        File.WriteAllBytes(Path.Combine(_folder, "sub", "deep.adf"), Disk(SuspiciousBlock()));

        Assert.That(Run("scan", _folder), Is.EqualTo(CliApp.ExitClean));
        Assert.That(Run("scan", _folder, "-r"), Is.EqualTo(CliApp.ExitFound));
    }

    [Test]
    public void Scan_as_json_gives_one_object_per_image()
    {
        string path = WriteDisk("bad.adf", SuspiciousBlock());

        int exit = Run("scan", path, "--json");

        Assert.That(exit, Is.EqualTo(CliApp.ExitFound));
        using JsonDocument document = JsonDocument.Parse(_out.ToString());
        Assert.That(document.RootElement.GetArrayLength(), Is.EqualTo(1));
        JsonElement first = document.RootElement[0];
        Assert.That(first.GetProperty("verdict").GetString(), Is.EqualTo("Suspicious"));
        Assert.That(first.GetProperty("needsRepair").GetBoolean(), Is.True);
        Assert.That(first.GetProperty("codeFindings").GetArrayLength(), Is.EqualTo(2));
    }

    [Test]
    public void A_missing_file_exits_2()
    {
        int exit = Run("scan", Path.Combine(_folder, "nothing.adf"));

        Assert.That(exit, Is.EqualTo(CliApp.ExitError));
        Assert.That(_error.ToString(), Does.Contain("Not found"));
    }

    [Test]
    public void A_file_that_is_not_a_disk_image_exits_2_and_says_why()
    {
        string path = Path.Combine(_folder, "tiny.adf");
        File.WriteAllBytes(path, new byte[100]);

        int exit = Run("scan", path);

        Assert.That(exit, Is.EqualTo(CliApp.ExitError));
        Assert.That(_out.ToString(), Does.Contain("at least the 1,024 bytes"));
    }

    [Test]
    public void Repair_replaces_a_suspicious_boot_block_and_keeps_a_backup()
    {
        byte[] bad = SuspiciousBlock();
        string path = WriteDisk("bad.adf", bad);

        int exit = Run("repair", path);

        Assert.That(exit, Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("REPAIRED"));
        Assert.That(StandardBootBlocks.Identify(File.ReadAllBytes(path).AsSpan(0, BootBlock.Size)), Is.EqualTo(StandardBootKind.Kickstart1x));
        Assert.That(File.ReadAllBytes(path + ".bootblock.bak"), Is.EqualTo(bad));
    }

    [Test]
    public void Repair_leaves_a_harmless_disk_alone_unless_forced()
    {
        byte[] loader = Bootable([0x4E, 0xAE, 0xFE, 0x38, 0x4E, 0x75]);
        string path = WriteDisk("game.adf", loader);

        Assert.That(Run("repair", path), Is.EqualTo(CliApp.ExitClean));
        Assert.That(File.ReadAllBytes(path).AsSpan(0, BootBlock.Size).SequenceEqual(loader), Is.True, "not a virus: must not be touched");

        Assert.That(Run("repair", path, "--force", "--clear"), Is.EqualTo(CliApp.ExitClean));
        Assert.That(BootBlock.IsCodeEmpty(File.ReadAllBytes(path).AsSpan(0, BootBlock.Size)), Is.True);
    }

    [Test]
    public void Repair_dry_run_changes_nothing()
    {
        byte[] original = Disk(SuspiciousBlock());
        string path = Path.Combine(_folder, "bad.adf");
        File.WriteAllBytes(path, original);

        int exit = Run("repair", path, "--dry-run");

        Assert.That(exit, Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("1 would be repaired"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(original));
        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1));
    }

    [Test]
    public void Repair_without_backup_writes_no_backup_file()
    {
        string path = WriteDisk("bad.adf", SuspiciousBlock());

        Run("repair", path, "--no-backup");

        Assert.That(Directory.GetFiles(_folder), Has.Length.EqualTo(1));
    }

    [Test]
    public void Extract_writes_the_1024_bytes_and_never_overwrites_a_file()
    {
        byte[] block = SuspiciousBlock();
        string path = WriteDisk("bad.adf", block);
        string output = Path.Combine(_folder, "boot.bin");

        Assert.That(Run("extract", path, output), Is.EqualTo(CliApp.ExitClean));
        Assert.That(File.ReadAllBytes(output), Is.EqualTo(block));

        Assert.That(Run("extract", path, output), Is.EqualTo(CliApp.ExitError), "the file is already there");
    }

    [Test]
    public void An_unknown_option_is_refused_instead_of_being_taken_as_a_file_name()
    {
        int exit = Run("scan", "--recursiv", _folder);

        Assert.That(exit, Is.EqualTo(CliApp.ExitError));
        Assert.That(_error.ToString(), Does.Contain("Unknown option --recursiv"));
    }

    [Test]
    public void No_command_prints_the_help_and_exits_2()
    {
        int exit = Run();

        Assert.That(exit, Is.EqualTo(CliApp.ExitError));
        Assert.That(_out.ToString(), Does.Contain("USAGE"));
    }

    [Test]
    public void Database_command_reports_the_built_in_list()
    {
        int exit = Run("database");

        Assert.That(exit, Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("3,078"));
        Assert.That(_out.ToString(), Does.Contain("352"));
    }

    [Test]
    public void Scan_names_each_infected_file_with_its_place_on_the_disk()
    {
        string path = WriteFloppyWithFile("disk.adf", "/Tool", "BAD"u8.ToArray());

        int exit = RunWithLibrary("scan", path);

        Assert.That(exit, Is.EqualTo(CliApp.ExitFound));
        Assert.That(_out.ToString(), Does.StartWith("VIRUS"));
        Assert.That(_out.ToString(), Does.Contain("INFECTED    : /Tool (3 bytes): Example Virus"));
        Assert.That(_out.ToString(), Does.Contain("Read about  : Example Virus: https://vht-dk.dk/amiga/desc/virus.htm (index)"));
        Assert.That(_out.ToString(), Does.Contain("1 infected file(s)"));
    }

    [Test]
    public void Json_has_the_verdict_of_the_disk_and_that_of_the_boot_block()
    {
        string path = WriteFloppyWithFile("disk.adf", "/Tool", "BAD"u8.ToArray());

        RunWithLibrary("scan", path, "--json");

        using JsonDocument document = JsonDocument.Parse(_out.ToString());
        JsonElement disk = document.RootElement[0];
        Assert.That(disk.GetProperty("verdict").GetString(), Is.EqualTo("Virus"));
        Assert.That(disk.GetProperty("bootVerdict").GetString(), Is.Not.EqualTo("Virus"));
        Assert.That(disk.GetProperty("needsRepair").GetBoolean(), Is.True);
        Assert.That(disk.GetProperty("infectedFiles")[0].GetProperty("path").GetString(), Is.EqualTo("/Tool"));
        Assert.That(disk.GetProperty("infectedFiles")[0].GetProperty("readAbout").GetString(), Is.EqualTo("https://vht-dk.dk/amiga/desc/virus.htm"));
    }

    [Test]
    public void Boot_only_reads_no_file()
    {
        string path = WriteFloppyWithFile("disk.adf", "/Tool", "BAD"u8.ToArray());

        Assert.That(RunWithLibrary("scan", path, "--boot-only"), Is.EqualTo(CliApp.ExitClean));
        Assert.That(_error.ToString(), Is.Empty);
    }

    [Test]
    public void Without_the_library_the_scan_says_how_to_get_it()
    {
        string path = WriteDisk("clean.adf", StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));

        Assert.That(Run("scan", path), Is.EqualTo(CliApp.ExitClean));
        Assert.That(_error.ToString(), Does.Contain("library download"));
    }

    [Test]
    public void A_library_file_that_is_not_the_tested_one_is_an_error_and_boot_blocks_are_still_checked()
    {
        string library = Path.Combine(_folder, "library");
        Directory.CreateDirectory(library);
        File.WriteAllText(Path.Combine(library, XvsPackage.FileName), "something else");
        string path = WriteDisk("bad.adf", SuspiciousBlock());

        int exit = new CliApp(_out, _error, useColour: false, library).Run(["scan", path]);

        Assert.That(exit, Is.EqualTo(CliApp.ExitError));
        Assert.That(_error.ToString(), Does.Contain("33.49"));
        Assert.That(_out.ToString(), Does.Contain("SUSPICIOUS"));
    }

    [Test]
    public void Library_without_a_download_says_so()
    {
        int exit = new CliApp(_out, _error, useColour: false, _folder).Run(["library"]);

        Assert.That(exit, Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("not downloaded"));
    }

    [Test]
    public void Repair_takes_the_virus_out_of_a_file_and_keeps_the_old_image()
    {
        string path = WriteFloppyWithFile("disk.adf", "/Tool", "one BAD"u8.ToArray());
        byte[] old = File.ReadAllBytes(path);

        Assert.That(RunWithLibrary("repair", path, "--dry-run"), Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("WOULD REPAIR").And.Contain("/Tool: Example Virus will be taken out."));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));

        Assert.That(RunWithLibrary("repair", path), Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("/Tool: Example Virus taken out.").And.Contain("NOT BOOTABLE"));
        Assert.That(File.ReadAllBytes(path + ".before-repair.bak"), Is.EqualTo(old));
        Assert.That(RunWithLibrary("scan", path), Is.EqualTo(CliApp.ExitClean));
    }

    [Test]
    public void Repair_deletes_a_file_that_is_the_virus_only_when_told_to()
    {
        string path = WriteFloppyWithFile("disk.adf", "/Tool", "VIRUS:Example"u8.ToArray());
        byte[] old = File.ReadAllBytes(path);

        Assert.That(RunWithLibrary("repair", path), Is.EqualTo(CliApp.ExitFound));
        Assert.That(_out.ToString(), Does.Contain("LEFT ALONE").And.Contain("can only be deleted").And.Contain("--delete-viruses"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));

        Assert.That(RunWithLibrary("repair", path, "--delete-viruses"), Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("/Tool: the whole file is Example, deleted."));
        Assert.That(RunWithLibrary("scan", path), Is.EqualTo(CliApp.ExitClean));
    }

    [Test]
    public void Repair_with_boot_only_leaves_the_files_as_they_are()
    {
        string path = WriteFloppyWithFile("disk.adf", "/Tool", "BAD"u8.ToArray());
        byte[] old = File.ReadAllBytes(path);

        Assert.That(RunWithLibrary("repair", path, "--boot-only"), Is.EqualTo(CliApp.ExitClean));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));
    }

    [Test]
    public void Repair_leaves_a_hard_disk_without_infected_files_alone()
    {
        AmigaHardDiskDriverProvider provider = new();
        string path = Path.Combine(_folder, "disk.hdf");
        byte[] image = provider.CreateBlank(provider.BlankLayouts[0].Id, new Dictionary<string, string>());
        File.WriteAllBytes(path, image);

        Assert.That(RunWithLibrary("repair", path, "--force"), Is.EqualTo(CliApp.ExitClean));
        Assert.That(_out.ToString(), Does.Contain("LEFT ALONE"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(image));
    }

    // Only with the real library: AMIGAVIRUSSCAN_VIRUS_LIBRARY names a folder with xvslibrary.lha.
    [Test]
    public void The_real_library_finds_the_harmless_test_virus_on_a_floppy()
    {
        string? library = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_VIRUS_LIBRARY");
        if (string.IsNullOrEmpty(library))
        {
            Assert.Ignore("Set AMIGAVIRUSSCAN_VIRUS_LIBRARY to a folder with " + XvsPackage.FileName + " to run this test.");
        }

        // The harmless test file of the antivirus industry, in parts so that this source file is not one.
        byte[] eicar = System.Text.Encoding.ASCII.GetBytes("X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*");
        string path = WriteFloppyWithFile("disk.adf", "/Test", eicar);

        int exit = new CliApp(_out, _error, useColour: false, library).Run(["scan", path]);

        Assert.That(exit, Is.EqualTo(CliApp.ExitFound));
        Assert.That(_out.ToString(), Does.Contain("EICAR AV-Testfile"));
    }

    [Test]
    public void What_a_repair_did_is_written_in_the_log()
    {
        ChangeLog log = new(Path.Combine(_folder, "Logs"));
        string boot = WriteDisk("bad.adf", SuspiciousBlock());
        string files = WriteFloppyWithFile("files.adf", "/Virus", "VIRUS:Example"u8.ToArray());

        RunWithLog("repair", boot, files, "--delete-viruses", "--dry-run");
        Assert.That(log.Read(), Is.Empty, "a dry run changes nothing");

        RunWithLog("repair", boot, files, "--delete-viruses");
        Assert.That(log.Read(), Has.Count.EqualTo(2));
        Assert.That(log.Read()[1], Does.Contain(boot).And.Contain("Boot block replaced. It was: ").And.Contain("bad.adf.bootblock.bak"));
        Assert.That(log.Read()[0], Does.Contain("/Virus: the whole file is Example, deleted.").And.Contain("files.adf.before-repair.bak"));
        Assert.That(_out.ToString(), Does.Contain("written in the log: " + log.FilePath));

        int RunWithLog(params string[] args)
            => new CliApp(_out, _error, useColour: false) { LibraryForTests = new WordLibrary(), Log = log }.Run(args);
    }

    private int RunWithLibrary(params string[] args)
        => new CliApp(_out, _error, useColour: false) { LibraryForTests = new WordLibrary() }.Run(args);

    private string WriteFloppyWithFile(string name, string file, byte[] content)
    {
        using MemoryStream stream = new();
        stream.Write(new AmigaFloppyDriverProvider().CreateBlank("amiga-880k", new Dictionary<string, string>()));
        stream.Position = 0;
        using AmigaFloppyDriver disk = new();
        disk.Mount(stream, readOnly: false);
        disk.WriteFile(file, content);
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, stream.ToArray());
        return path;
    }

    // Calls every file with the word BAD in it a virus.
    private sealed class WordLibrary : IVirusLibrary
    {
        public string Version => "words";

        public int LargestFile => 1_000_000;

        public FileCheck CheckFile(ReadOnlySpan<byte> content)
            // A file that starts with VIRUS: is a virus as a whole; the rest of the line is its name.
            => content.StartsWith("VIRUS:"u8) ? new FileCheck(AmigaFileKind.FileVirus, System.Text.Encoding.ASCII.GetString(content[6..]).Split('\n')[0])
                : content.IndexOf("BAD"u8) >= 0 ? new FileCheck(AmigaFileKind.LinkVirus, "Example Virus") : new FileCheck(AmigaFileKind.Data, "Data file");

        // The word is taken out, which leaves a clean file.
        public FileRepair RepairFile(ReadOnlySpan<byte> content)
        {
            int at = content.IndexOf("BAD"u8);
            return at < 0
                ? new FileRepair(null, "Data file", "There is no virus in it.")
                : new FileRepair([.. content[..at], .. content[(at + 3)..]], "Example Virus", string.Empty);
        }

        public BootCheck CheckBootBlock(ReadOnlySpan<byte> block) => new BootCheck(false, "Unknown");
    }

    private int Run(params string[] args) => new CliApp(_out, _error, useColour: false).Run(args);

    private string WriteDisk(string name, byte[] bootBlock)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, Disk(bootBlock));
        return path;
    }

    private static byte[] Disk(byte[] bootBlock)
    {
        byte[] image = new byte[AdfImage.DoubleDensitySize];
        bootBlock.CopyTo(image, 0);
        return image;
    }

    private static byte[] SuspiciousBlock() => Bootable(s_virusLikeCode);

    private static byte[] Bootable(byte[] code)
    {
        byte[] block = new byte[BootBlock.Size];
        block[0] = (byte)'D';
        block[1] = (byte)'O';
        block[2] = (byte)'S';
        code.CopyTo(block, BootBlock.CodeOffset);
        BootBlock.WriteChecksum(block);
        return block;
    }
}
