//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using AmigaVirusScan.Core;
using Avalonia.Threading;
using NUnit.Framework;
using RetroFrame.Avalonia.Controls;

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
    public static void Until(Func<bool> condition, string what)
    {
        DateTime end = DateTime.UtcNow.AddSeconds(30);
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
