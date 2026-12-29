//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using Avalonia;
using Avalonia.Input;
using Avalonia.Headless;
using Avalonia.Headless.NUnit;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using NUnit.Framework;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// Writes PNG pictures of the window, to look at. Run by name with <c>AMIGAVIRUSSCAN_PICTURES</c>
/// set to a folder; <c>AMIGAVIRUSSCAN_PICTURE_DISKS</c> may name a folder of disk images to show.
/// </summary>
[TestFixture]
[Explicit("writes pictures; run by name with AMIGAVIRUSSCAN_PICTURES set")]
public sealed class WindowPictures
{
    // In the words of the program, with times and folders of nobody's own.
    private const string LogForPicture = """
        2026-01-10 19:02:11  D:\Amiga\Utilities 3.adf
            Boot block replaced. It was: SCA Virus. Installed the standard Kickstart 1.x boot block (file system flags 0).
            Old boot block saved in D:\Amiga\Utilities 3.adf.bootblock.bak

        2026-01-10 19:05:40  D:\Amiga\Games 7.adf
            /C/Dir: Butonic 3.00 taken out.
            The image as it was is kept in D:\Amiga\Games 7.adf.before-repair.bak

        2026-01-11 10:14:03  D:\Amiga\Letters 1989.adf
            /Letter to Anna: renamed to Letter.
            The image as it was is kept in D:\Amiga\Letters 1989.adf.before-change.bak

        2026-01-11 10:15:27  D:\Amiga\Letters 1989.adf
            /Old letter: deleted.
            /Old letter.info: deleted.


        """;

    [AvaloniaTest]
    public void Take()
    {
        string? folder = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_PICTURES");
        if (string.IsNullOrEmpty(folder))
        {
            Assert.Ignore("AMIGAVIRUSSCAN_PICTURES is not set");
            return;
        }

        Directory.CreateDirectory(folder);
        ThemeMode mode = ThemeManager.Instance.Mode;
        string light = ThemeManager.Instance.LightThemeId;
        string dark = ThemeManager.Instance.DarkThemeId;
        try
        {
            TakeAll(folder, "Light");
            TakeAll(folder, "RetroDark");
            TakeAll(folder, "WorkbenchBlue");
        }
        finally
        {
            ThemeManager.Instance.SetTheme(light, persist: false);
            ThemeManager.Instance.SetTheme(dark, persist: false);
            ThemeManager.Instance.SetMode(mode, persist: false);
        }
    }

    private static void TakeAll(string folder, string theme)
    {
        ThemeManager.Instance.Apply(theme, persist: false);
        using WindowHost host = new WindowHost();

        // The tests do not start the MCP server; the real program shows its address here.
        host.Window.ShowMcp("MCP 127.0.0.1:5723", null);
        Picture(host.Window, folder, theme + "-empty");

        string? disks = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_PICTURE_DISKS");
        host.Window.LibraryForTests = new WindowHost.WordLibrary("Butonic 3.00");
        if (string.IsNullOrEmpty(disks))
        {
            host.WriteClean("clean.adf");
            host.WriteSuspicious("bad.adf");
            host.WriteFloppyWithFiles("infected-files.adf", infected: true);
            host.WriteHardDisk("workbench.hdf", infected: false);
            host.WriteArchive("space-race.lha", infected: true);
            disks = host.Folder;
        }

        else
        {
            // For the documentation: a disk with files, one of them infected, beside the ones that are there.
            string infected = Path.Combine(disks, "Games 7.adf");
            if (!File.Exists(infected))
            {
                File.Copy(host.WriteFloppyWithFiles("Games 7.adf", infected: true), infected);
                File.Delete(Path.Combine(host.Folder, "Games 7.adf"));
            }

            string archive = Path.Combine(disks, "Space Race.lha");
            if (!File.Exists(archive))
            {
                File.Copy(host.WriteArchive("Space Race.lha", infected: true), archive);
                File.Delete(Path.Combine(host.Folder, "Space Race.lha"));
            }
        }

        host.Add(disks);
        Picture(host.Window, folder, theme + "-added");
        host.Scan(disks);
        Picture(host.Window, folder, theme + "-list");

        for (int i = 0; i < host.Window.Rows.Count; i++)
        {
            if (host.Window.Rows[i].HasInfectedFiles)
            {
                host.Window.Commands["ui.disk.select"].Invoke([host.Window.Rows[i].Path]);
                Picture(host.Window, folder, theme + "-infected-files");
                break;
            }
        }

        for (int i = 0; i < host.Window.Rows.Count; i++)
        {
            if (host.Window.Rows[i].HasInfectedFiles)
            {
                host.Window.Commands["ui.directory.select"].Invoke([host.Window.Rows[i].Path + "/C/Dir"]);
                Picture(host.Window, folder, theme + "-directory");
                host.Window.RunCommand("ui.disk.open");
                WindowHost.Until(() => host.Window.CurrentDisk is { Virus: not null } page && page.ShownLines.Count > 0, "the disk tab");
                Picture(host.Window, folder, theme + "-disk");
                DiskPage opened = host.Window.CurrentDisk!;
                Point onFile = DiskTabTests.CentreOf(host, opened, "Dir");
                host.Window.MouseDown(onFile, MouseButton.Right);
                host.Window.MouseUp(onFile, MouseButton.Right);
                WindowHost.Until(() => opened.FileMenu.IsOpen, "the menu");
                Picture(host.Window, folder, theme + "-disk-menu");
                opened.FileMenu.Close();
                WindowHost.Until(() => !opened.FileMenu.IsOpen, "the menu to close");
                host.Window.RunCommand("ui.browse.delete");
                Picture(host.Question(), folder, theme + "-delete-file");
                host.Answer("Cancel");
                host.Window.Commands["ui.browse.rename"].Invoke(["Directory"]);
                Picture(host.Question(), folder, theme + "-rename-file");
                host.Answer("Cancel");
                host.Window.Commands["ui.browse.copy"].Invoke([host.Folder]);
                Picture(host.Question(), folder, theme + "-copy-infected");
                host.Question().Press("Cancel");
                WindowHost.Until(() => !host.Window.CurrentDisk!.IsCopying, "the question to close");
                host.Window.RunCommand("ui.browse.view", "hex");
                Picture(host.Window, folder, theme + "-disk-hex");
                host.Window.RunCommand("ui.browse.view", "text");
                host.Window.Commands["ui.browse.folder"].Invoke(["/"]);
                WindowHost.Until(() => host.Window.CurrentDisk!.Folder == "/", "the top folder");
                Picture(host.Window, folder, theme + "-disk-top");
                host.Window.Commands["ui.tab.show"].Invoke(["disks"]);
                break;
            }
        }

        // What is in a disk image that is in an archive.
        for (int i = 0; i < host.Window.Rows.Count; i++)
        {
            if (host.Window.Rows[i].IsArchive)
            {
                host.Window.Commands["ui.directory.select"].Invoke([host.Window.Rows[i].Path + "/Game/Disk.1/C/Dir"]);
                WindowHost.Until(() => DirectoryTreeTests.SelectedLine(host) != null, "the picked line in the tree");
                Picture(host.Window, folder, theme + "-archive");
                break;
            }
        }

        host.Window.RunCommand("ui.library.download");
        Picture(host.Question(), folder, theme + "-library");
        host.Answer("Not now");
        host.Window.Commands["ui.disk.select"].Invoke([host.Window.Rows[0].Path]);
        host.Window.RunCommand("ui.repair.start");
        Picture(host.Question(), folder, theme + "-question");
        host.Answer("Cancel");

        string log = MainWindow.Log.FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(log)!);
        File.WriteAllText(log, LogForPicture);
        host.Window.RunCommand("ui.log.open");
        host.Window.OpenLogPage!.Show(string.Join("\n\n", MainWindow.Log.Read()), "C:\\Users\\Anna\\AppData\\Local\\AmigaVirusScan\\Logs\\changes.log");
        Picture(host.Window, folder, theme + "-log");
        host.Window.Commands["ui.tab.close"].Invoke(["log"]);
        File.Delete(log);

        host.Window.RunCommand("ui.settings.open", "Scanning");
        Picture(host.Window, folder, theme + "-settings");
        host.Window.RunCommand("ui.settings.open", "Storage");
        Picture(host.Window, folder, theme + "-storage");
        host.Window.RunCommand("ui.about.open");
        Picture(host.Window, folder, theme + "-about");
        host.Window.RunCommand("ui.settings.cancel");

        // The question for a disk with a file to delete. The disk is taken off the list again.
        string both = host.WriteFloppyWithFiles("Games 7.adf", infected: true, virusFile: true);
        host.Scan(both);
        host.Window.Commands["ui.disk.select"].Invoke([both]);
        host.Window.RunCommand("ui.repair.start");
        Picture(host.Question(), folder, theme + "-repair-files");
        host.Answer("Cancel");
        host.Window.RunCommand("ui.disk.remove");

        host.Window.Width = host.Window.MinWidth;
        host.Window.Height = host.Window.MinHeight;
        Picture(host.Window, folder, theme + "-smallest");
    }

    private static void Picture(Avalonia.Controls.Window window, string folder, string name)
    {
        // The headless renderer draws on its own timer; tick it so the picture is the window now.
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        Dispatcher.UIThread.RunJobs();
        using WriteableBitmap? frame = window.CaptureRenderedFrame();
        Assert.That(frame, Is.Not.Null);
        frame!.Save(Path.Combine(folder, name + ".png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }
}
