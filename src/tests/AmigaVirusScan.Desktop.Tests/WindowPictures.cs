//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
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

        host.Window.RunCommand("ui.settings.open", "Scanning");
        Picture(host.Window, folder, theme + "-settings");
        host.Window.RunCommand("ui.settings.open", "Storage");
        Picture(host.Window, folder, theme + "-storage");
        host.Window.RunCommand("ui.about.open");
        Picture(host.Window, folder, theme + "-about");
        host.Window.RunCommand("ui.settings.cancel");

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
