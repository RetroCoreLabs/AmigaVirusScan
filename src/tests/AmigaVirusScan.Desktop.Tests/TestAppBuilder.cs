//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.IO;
using Avalonia;
using Avalonia.Headless;
using Avalonia.Headless.NUnit;
using NUnit.Framework;

[assembly: AvaloniaTestApplication(typeof(AmigaVirusScan.Desktop.Tests.TestAppBuilder))]

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// Starts the real <see cref="App"/> without a display, so the real theme is loaded: a control
/// without its theme draws nothing and a test of it would prove nothing.
/// </summary>
public static class TestAppBuilder
{
    internal static readonly AvaloniaHeadlessPlatformOptions HeadlessOptions = new AvaloniaHeadlessPlatformOptions
    {
        // Real drawing (Skia), so a test can take a picture of the window.
        UseHeadlessDrawing = false,
        ShouldRenderOnUIThread = true,
    };

    public static AppBuilder BuildAvaloniaApp()
    {
        // Before the program starts: it loads its settings, and theme choices save themselves. The
        // tests get their own folder, so the user's real settings are never read or written.
        TestFolders.Root ??= Path.Combine(Path.GetTempPath(), "AmigaVirusScan.DesktopTests." + Guid.NewGuid().ToString("N"));
        UiSettings.FileForTests ??= Path.Combine(TestFolders.Root, "ui-settings.json");
        AppFiles.Folders = new RetroFrame.Storage.AppFolders(
            AppFiles.AppName,
            Path.Combine(TestFolders.Root, "Home"),
            Path.Combine(TestFolders.Root, "Local"),
            null);
        return AppBuilder.Configure<App>().UseSkia().UseHeadless(HeadlessOptions);
    }
}

/// <summary>
/// Removes the tests' own settings folder when all tests are done.
/// </summary>
[SetUpFixture]
public class TestFolders
{
    internal static string? Root { get; set; }

    [OneTimeTearDown]
    public void Delete()
    {
        if (Root != null && Directory.Exists(Root))
        {
            Directory.Delete(Root, recursive: true);
        }
    }
}
