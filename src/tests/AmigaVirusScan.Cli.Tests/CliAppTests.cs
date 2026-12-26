//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.IO;
using System.Text.Json;
using AmigaVirusScan.Core;
using NUnit.Framework;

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
