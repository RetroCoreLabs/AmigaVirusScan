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
using System.Threading;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NUnit.Framework;
using RetroFrame.Avalonia.Controls;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// A shown main window and a temporary folder with disk images for it; both go away with Dispose.
/// </summary>
internal sealed class WindowHost : IDisposable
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

    /// <summary>
    /// A loader that only reads the disk: <c>jsr -456(a6)</c> (DoIO), <c>rts</c>.
    /// </summary>
    private static readonly byte[] s_loaderCode = [0x4E, 0xAE, 0xFE, 0x38, 0x4E, 0x75];

    public WindowHost()
    {
        Folder = Path.Combine(Path.GetTempPath(), "AmigaVirusScan.WindowTests." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Folder);
        Window = new MainWindow();
        Window.Show();
        Dispatcher.UIThread.RunJobs();
    }

    public string Folder { get; }

    public MainWindow Window { get; }

    public static byte[] SuspiciousBlock() => Bootable(s_virusLikeCode);

    public static byte[] LoaderBlock() => Bootable(s_loaderCode);

    /// <summary>
    /// Writes a double density image with a boot block, and gives its path.
    /// </summary>
    public string WriteDisk(string name, byte[] bootBlock)
    {
        byte[] image = new byte[AdfImage.DoubleDensitySize];
        bootBlock.CopyTo(image, 0);
        string path = Path.Combine(Folder, name);
        File.WriteAllBytes(path, image);
        return path;
    }

    public string WriteSuspicious(string name) => WriteDisk(name, SuspiciousBlock());

    public string WriteClean(string name) => WriteDisk(name, StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));

    /// <summary>
    /// Writes a floppy with files on it: two clean ones and, when asked, two with the word the test library
    /// calls a virus.
    /// </summary>
    public string WriteFloppyWithFiles(string name, bool infected, bool virusFile = false)
        => WriteFiles(name, new AmigaFloppyDriver(), new AmigaFloppyDriverProvider().CreateBlank("amiga-880k", new Dictionary<string, string>()), infected, virusFile);

    /// <summary>
    /// Writes an archive of an installed game, with a program and a disk image in it. When asked, the program and a file
    /// on the disk image have the word the test library calls a virus.
    /// </summary>
    public string WriteArchive(string name, bool infected)
    {
        string floppy = WriteFloppyWithFiles("disk.tmp", infected);
        byte[] image = File.ReadAllBytes(floppy);
        File.Delete(floppy);
        string path = Path.Combine(Folder, name);
        File.WriteAllBytes(path, TestFiles.TestArchive.Make(
            ("Game/Game.slave", System.Text.Encoding.ASCII.GetBytes(infected ? "BAD" : "fine")),
            ("Game/Disk.1", image),
            ("Game/ReadMe", "Double click the icon to start."u8.ToArray()),
            ("Game.info", "fine"u8.ToArray())));
        return path;
    }

    /// <summary>
    /// Writes a small hard disk with the same files.
    /// </summary>
    public string WriteHardDisk(string name, bool infected)
    {
        AmigaHardDiskDriverProvider provider = new AmigaHardDiskDriverProvider();
        return WriteFiles(name, new AmigaHardDiskDriver(), provider.CreateBlank(provider.BlankLayouts[0].Id, new Dictionary<string, string>()), infected);
    }

    private string WriteFiles(string name, IFileSystemDriver disk, byte[] blank, bool infected, bool virusFile = false)
    {
        using MemoryStream stream = new MemoryStream();
        stream.Write(blank);
        stream.Position = 0;
        using (disk)
        {
            disk.Mount(stream, readOnly: false);
            DirectoryEntry[] top = disk.ListDirectory("/");
            string root = top.Length > 0 && top[0].Metadata.IsDirectory ? "/" + top[0].Name : string.Empty;
            disk.CreateDirectory(root + "/C");
            disk.WriteFile(root + "/C/List", "fine"u8.ToArray());
            disk.WriteFile(root + "/ReadMe", "fine"u8.ToArray());
            if (infected)
            {
                disk.WriteFile(root + "/C/Dir", "BAD"u8.ToArray());
                disk.WriteFile(root + "/C/Copy", "BAD too"u8.ToArray());
            }

            if (virusFile)
            {
                disk.WriteFile(root + "/Virus", "VIRUS:Example"u8.ToArray());
            }
        }

        return Save(name, stream);
    }

    /// <summary>
    /// Writes a floppy with a small file for each name. A folder in a name is made when it is not there yet.
    /// </summary>
    public string WriteFloppyWithNames(string name, params string[] files) => WriteFloppyWithContent(name, "fine", files);

    /// <summary>
    /// As <see cref="WriteFloppyWithNames"/>, with the same text in every file.
    /// </summary>
    public string WriteFloppyWithContent(string name, string text, params string[] files)
    {
        using MemoryStream stream = new MemoryStream();
        stream.Write(new AmigaFloppyDriverProvider().CreateBlank("amiga-880k", new Dictionary<string, string>()));
        stream.Position = 0;
        using (AmigaFloppyDriver disk = new AmigaFloppyDriver())
        {
            disk.Mount(stream, readOnly: false);
            HashSet<string> folders = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < files.Length; i++)
            {
                for (int slash = files[i].IndexOf('/'); slash > 0; slash = files[i].IndexOf('/', slash + 1))
                {
                    if (folders.Add(files[i].Substring(0, slash)))
                    {
                        disk.CreateDirectory("/" + files[i].Substring(0, slash));
                    }
                }

                disk.WriteFile("/" + files[i], System.Text.Encoding.ASCII.GetBytes(text));
            }
        }

        return Save(name, stream);
    }

    /// <summary>
    /// Does to the first file with a text what the Saddam virus does: IRAK in front of its data block, and the rest
    /// combined with the block's place on the disk.
    /// </summary>
    public static void Scramble(string path, string text)
    {
        byte[] image = File.ReadAllBytes(path);
        int block = image.AsSpan().IndexOf(System.Text.Encoding.ASCII.GetBytes(text)) / 512 * 512;
        "IRAK"u8.CopyTo(image.AsSpan(block));
        for (int i = 4; i < 512; i += 4)
        {
            Span<byte> word = image.AsSpan(block + i, 4);
            BinaryPrimitives.WriteUInt32BigEndian(word, BinaryPrimitives.ReadUInt32BigEndian(word) ^ (uint)block);
        }

        File.WriteAllBytes(path, image);
    }

    private string Save(string name, MemoryStream stream)
    {
        string path = Path.Combine(Folder, name);
        File.WriteAllBytes(path, stream.ToArray());
        return path;
    }

    /// <summary>
    /// Adds files or folders to the window and waits until they are in the list.
    /// </summary>
    public void Add(params string[] targets)
    {
        Window.StartAdd(new List<string>(targets));
        Until(() => !Window.IsBusy, "the files to be added");
    }

    /// <summary>
    /// Adds files or folders, asks for the scan, and waits until it is done.
    /// </summary>
    public void Scan(params string[] targets)
    {
        Add(targets);
        Window.RunCommand("ui.scan.start");
        Until(() => !Window.IsBusy, "the scan to end");
    }

    /// <summary>
    /// Waits for a question on screen.
    /// </summary>
    public DialogWindow Question()
    {
        Until(() => Dialogs.Open.Count > 0, "a question on screen");
        return Dialogs.Open[Dialogs.Open.Count - 1];
    }

    /// <summary>
    /// Presses a button of the open question and waits until it is gone and the work is done.
    /// </summary>
    public void Answer(string button)
    {
        Assert.That(Question().Press(button), Is.True, "the question has a button " + button);
        Until(() => Dialogs.Open.Count == 0 && !Window.IsBusy, "the question to close and the work to end");
    }

    /// <summary>
    /// Lets the window work until a condition holds; fails after 30 seconds.
    /// </summary>
    public static void Until(Func<bool> condition, string what, int seconds = 30)
    {
        DateTime end = DateTime.UtcNow.AddSeconds(seconds);
        Dispatcher.UIThread.RunJobs();
        while (!condition())
        {
            Assert.That(DateTime.UtcNow, Is.LessThan(end), "timed out waiting for " + what);
            Thread.Sleep(5);
            Dispatcher.UIThread.RunJobs();
        }
    }

    public void Dispose()
    {
        // A test that failed half-way can leave a question open; it would refuse the window's close.
        while (Dialogs.Open.Count > 0)
        {
            Dialogs.Open[Dialogs.Open.Count - 1].Close();
            Dispatcher.UIThread.RunJobs();
        }

        Window.RunCommand("ui.settings.cancel");
        Window.Close();
        Dispatcher.UIThread.RunJobs();
        Directory.Delete(Folder, recursive: true);
    }

    // Calls every file with the word BAD in it a virus, by the name given.
    internal sealed class WordLibrary(string virus = "Example Virus") : IVirusLibrary
    {
        public string Version => "words";

        public int LargestFile => 1_000_000;

        public FileCheck CheckFile(ReadOnlySpan<byte> content)
            // A file that starts with VIRUS: is a virus as a whole; the rest of the line is its name.
            => content.StartsWith("VIRUS:"u8) ? new FileCheck(AmigaFileKind.FileVirus, System.Text.Encoding.ASCII.GetString(content[6..]).Split('\n')[0])
                : content.Length < AdfImage.DoubleDensitySize && !AmigaDisk.IsArchive(content) && content.IndexOf("BAD"u8) >= 0 ? new FileCheck(AmigaFileKind.LinkVirus, virus) : new FileCheck(AmigaFileKind.Data, "Data file");

        // The word is taken out, which leaves a clean file.
        public FileRepair RepairFile(ReadOnlySpan<byte> content)
        {
            int at = content.IndexOf("BAD"u8);
            return at < 0
                ? new FileRepair(null, "Data file", "There is no virus in it.")
                : new FileRepair([.. content[..at], .. content[(at + 3)..]], virus, string.Empty);
        }

        public BootCheck CheckBootBlock(ReadOnlySpan<byte> block) => new BootCheck(false, "Unknown");
    }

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

/// <summary>
/// Reads the list a question shows.
/// </summary>
internal static class DialogLines
{
    public static List<string> Items(this DialogWindow question)
    {
        List<string> lines = new List<string>();
        Dispatcher.UIThread.RunJobs();
        List<Visual> all = [.. question.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is ScrollViewer { Name: "DialogListScroll", Content: StackPanel panel })
            {
                for (int j = 0; j < panel.Children.Count; j++)
                {
                    lines.Add(((TextBlock)panel.Children[j]).Text ?? string.Empty);
                }
            }
        }

        return lines;
    }
}
