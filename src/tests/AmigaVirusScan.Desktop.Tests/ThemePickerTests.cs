//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.NUnit;
using Avalonia.Interactivity;
using Avalonia.LogicalTree;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using NUnit.Framework;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// A click on a theme puts that theme on screen, whatever theme it is and whatever Windows is set
/// to. The list is always RetroFrame's own, read when the test runs, so a new theme is tested too.
/// </summary>
/// <remarks>
/// The fault these were written for: with Follow Windows on and Windows set to light, a click on a
/// dark theme such as Workbench Blue was saved but nothing changed on screen and nothing was said.
/// Without a display Windows counts as light, so every dark theme is that case here.
/// </remarks>
[TestFixture]
public sealed class ThemePickerTests
{
    [TearDown]
    public void BackToTheFirstRun()
    {
        ThemeManager.Instance.SetTheme("Light", persist: false);
        ThemeManager.Instance.SetTheme("RetroDark", persist: false);
        ThemeManager.Instance.SetMode(ThemeMode.FollowWindows, persist: false);
    }

    [AvaloniaTest]
    public void Every_theme_in_the_bottom_picker_is_put_on_screen()
    {
        using WindowHost host = new WindowHost();
        StringBuilder problems = new StringBuilder();
        IReadOnlyList<ThemeDefinition> themes = ThemeManager.Instance.Themes;
        Assert.That(themes, Has.Count.GreaterThan(1));
        for (int i = 0; i < themes.Count; i++)
        {
            Click(host.Window.Frame.ThemePicker.Choices, themes[i]);
            CheckInUse(themes[i], host.Window.Frame.ErrorMessage, problems);
            CheckDrawn(host.Window, themes[i], problems);
        }

        Assert.That(problems.ToString(), Is.Empty);
    }

    [AvaloniaTest]
    public void Every_theme_in_the_Settings_picker_is_put_on_screen()
    {
        using WindowHost host = new WindowHost();
        host.Window.RunCommand("ui.settings.open");
        StringBuilder problems = new StringBuilder();
        IReadOnlyList<ThemeDefinition> themes = ThemeManager.Instance.Themes;
        for (int i = 0; i < themes.Count; i++)
        {
            Click(host.Window.OpenSettingsPage!.Tab.ThemeChoices, themes[i]);
            CheckInUse(themes[i], host.Window.Frame.ErrorMessage, problems);
        }

        Assert.That(problems.ToString(), Is.Empty);
    }

    [AvaloniaTest]
    public void A_pick_ends_following_Windows_and_the_status_line_says_so()
    {
        using WindowHost host = new WindowHost();
        ThemeManager themes = ThemeManager.Instance;
        ThemeChoices picker = host.Window.Frame.ThemePicker.Choices;

        // Windows is light and so is this theme; it is a pick all the same.
        Click(picker, themes.Find("Glacier")!);
        Assert.That(themes.ActiveThemeId, Is.EqualTo("Glacier"));
        Assert.That(themes.Mode, Is.EqualTo(ThemeMode.Light));
        Assert.That(host.Window.Frame.StatusText, Does.Contain("Glacier").And.Contain("Follow Windows is now off"));

        themes.SetMode(ThemeMode.FollowWindows, persist: false);
        Click(picker, themes.Find("WorkbenchBlue")!);
        Assert.That(themes.ActiveThemeId, Is.EqualTo("WorkbenchBlue"));
        Assert.That(themes.Mode, Is.EqualTo(ThemeMode.Dark));
        Assert.That(host.Window.Frame.StatusText, Does.Contain("Workbench Blue").And.Contain("Follow Windows is now off"));
        Assert.That(UiSettings.Instance.Theme, Does.StartWith("Dark;Glacier;WorkbenchBlue"), "and it is there again at the next start");
    }

    [AvaloniaTest]
    public void A_theme_choice_that_cannot_be_saved_is_said_in_the_error_strip()
    {
        using WindowHost host = new WindowHost();
        string? file = UiSettings.FileForTests;
        try
        {
            // A folder cannot be made below a file, so the settings cannot be written.
            string blocker = Path.Combine(host.Folder, "a file");
            File.WriteAllText(blocker, "x");
            UiSettings.FileForTests = Path.Combine(blocker, "ui-settings.json");

            Click(host.Window.Frame.ThemePicker.Choices, ThemeManager.Instance.Find("WorkbenchBlue")!);

            Assert.That(ThemeManager.Instance.ActiveThemeId, Is.EqualTo("WorkbenchBlue"), "it is used all the same");
            Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("could not be saved"));
        }
        finally
        {
            UiSettings.FileForTests = file;
        }
    }

    [AvaloniaTest]
    public void A_theme_that_does_not_exist_is_said_in_the_error_strip()
    {
        using WindowHost host = new WindowHost();
        string before = ThemeManager.Instance.ActiveThemeId;

        host.Window.Frame.ThemePicker.Choices.PickTheme!("NoSuchTheme");

        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("NoSuchTheme"));
        Assert.That(ThemeManager.Instance.ActiveThemeId, Is.EqualTo(before));
    }

    // Follows Windows (the first-run setting), shows the list the theme is in, and clicks its tile.
    private static void Click(ThemeChoices choices, ThemeDefinition theme)
    {
        ThemeManager.Instance.SetMode(ThemeMode.FollowWindows, persist: false);
        choices.LightShown = theme.IsLight;
        Dispatcher.UIThread.RunJobs();
        Button? tile = Find(choices, "Theme_" + theme.Id);
        Assert.That(tile, Is.Not.Null, "the picker has a tile for " + theme.DisplayName);
        tile!.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Dispatcher.UIThread.RunJobs();
    }

    private static void CheckInUse(ThemeDefinition theme, string? error, StringBuilder problems)
    {
        if (!string.IsNullOrEmpty(error))
        {
            problems.AppendLine(theme.DisplayName + ": the window says " + error);
        }

        if (ThemeManager.Instance.ActiveThemeId != theme.Id)
        {
            problems.AppendLine(theme.DisplayName + ": clicked, but " + ThemeManager.Instance.ActiveThemeId + " is in use");
        }
    }

    // The theme's window colour covers a real area of the drawn window, not just a line.
    private static void CheckDrawn(Window window, ThemeDefinition theme, StringBuilder problems)
    {
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        Dispatcher.UIThread.RunJobs();
        using WriteableBitmap frame = window.CaptureRenderedFrame()!;
        using ILockedFramebuffer pixels = frame.Lock();
        Color wanted = Color.Parse(theme.Palette.Window);
        bool blueFirst = pixels.Format == PixelFormat.Bgra8888;
        Assert.That(blueFirst || pixels.Format == PixelFormat.Rgba8888, Is.True, "a pixel format this test can read: " + pixels.Format);
        byte first = blueFirst ? wanted.B : wanted.R;
        byte third = blueFirst ? wanted.R : wanted.B;
        byte[] row = new byte[pixels.Size.Width * 4];
        int count = 0;
        for (int y = 0; y < pixels.Size.Height; y++)
        {
            Marshal.Copy(pixels.Address + (y * pixels.RowBytes), row, 0, row.Length);
            for (int x = 0; x < row.Length; x += 4)
            {
                if (row[x] == first && row[x + 1] == wanted.G && row[x + 2] == third)
                {
                    count++;
                }
            }
        }

        if (count < pixels.Size.Width * pixels.Size.Height / 200)
        {
            problems.AppendLine(theme.DisplayName + ": its window colour covers only " + count + " pixels");
        }
    }

    private static Button? Find(ILogical parent, string name)
    {
        IReadOnlyList<ILogical> children = parent.LogicalChildren;
        for (int i = 0; i < children.Count; i++)
        {
            if (children[i] is Button button && button.Name == name)
            {
                return button;
            }

            Button? deeper = Find(children[i], name);
            if (deeper != null)
            {
                return deeper;
            }
        }

        return null;
    }
}
