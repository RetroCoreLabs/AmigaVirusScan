//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AmigaVirusScan.Desktop.Services.Mcp;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The Avalonia application object for AmigaVirusScan.
/// </summary>
/// <remarks>
/// It loads App.axaml, sets up the colour theme, opens <see cref="MainWindow"/> and starts the MCP
/// server that lives inside the program.
/// </remarks>
public partial class App : Application
{
    /// <inheritdoc/>
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    /// <inheritdoc/>
    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop && AppFiles.HomeMissing)
        {
            // The data folder was moved to a place that is not there now (a drive unplugged).
            // Nothing may be read from it yet, so the question is painted in the default theme, and
            // the program waits for the answer instead of closing for want of a window.
            ThemeManager.Instance.Initialize(this, null, null);
            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            _ = StartWhenHomeIsFoundAsync(desktop);
        }
        else
        {
            Start(ApplicationLifetime as IClassicDesktopStyleApplicationLifetime, showNow: false);
        }

        base.OnFrameworkInitializationCompleted();
    }

    // Asks where the missing data folder is; quits when the user chooses to, otherwise starts as normal.
    private async Task StartWhenHomeIsFoundAsync(IClassicDesktopStyleApplicationLifetime desktop)
    {
        RetroFrame.Storage.AppFolders folders = AppFiles.Folders;
        if (!await RetroFrame.Avalonia.Controls.HomeFolderCheck.ResolveMissingHomeAsync(folders))
        {
            desktop.Shutdown();
            return;
        }

        AppFiles.Prepare(folders);

        // Back to the normal rule (Avalonia's default): the program ends when its last window closes.
        desktop.ShutdownMode = ShutdownMode.OnLastWindowClose;
        Start(desktop, showNow: true);
    }

    // Sets up the theme from the saved settings, then makes and shows the main window.
    private void Start(IClassicDesktopStyleApplicationLifetime? desktop, bool showNow)
    {
        // The user's own themes are read first, then the saved choice is applied, all BEFORE any
        // window is created, so the very first frame is painted with the right colours.
        IReadOnlyList<string> skipped = ThemeManager.Instance.LoadUserThemes(AppFiles.Folders.Themes);
        ThemeManager.Instance.Initialize(this, UiSettings.Instance.Theme, SaveTheme);

        if (desktop == null)
        {
            return;
        }

        MainWindow window = new MainWindow();
        if (skipped.Count > 0)
        {
            window.Frame.ErrorMessage = "Themes not read: " + string.Join("; ", skipped);
        }

        // The window opens as it was left. Done here and not in the window, so a test that makes a
        // window does not move it to where the user's real window was.
        UiSettings settings = UiSettings.Instance;
        window.Frame.SidePanelState = settings.SidePanel;
        window.Frame.SidePanelWidth = settings.SidePanelWidth;
        bool firstRun = settings.MainWindow.Width <= 0;
        settings.MainWindow.Track(window, _ =>
        {
            settings.SidePanel = window.Frame.ChosenSidePanelState;
            settings.SidePanelWidth = window.Frame.SidePanelWidth;
            settings.Save();
        });
        if (firstRun && window.Screens.Primary is { } screen)
        {
            // First run: 80% of the main monitor, centred.
            window.Width = Math.Max(window.MinWidth, screen.WorkingArea.Width / screen.Scaling * 0.8);
            window.Height = Math.Max(window.MinHeight, screen.WorkingArea.Height / screen.Scaling * 0.8);
        }

        desktop.MainWindow = window;
        StartMcp(desktop, window);

        // Disk images named on the command line (dropped on the .exe, or "Open with") are scanned at once.
        string[]? args = desktop.Args;
        if (args != null && args.Length > 0)
        {
            window.Opened += (_, _) => window.AddFromCommandLine(args);
        }

        // Asked once, when the window is on screen: without the library only boot blocks are checked.
        window.Opened += (_, _) => window.OfferLibrary();

        // After the start-up question the lifetime is already running, so it no longer shows the main window.
        if (showNow)
        {
            window.Show();
        }
    }

    // The MCP server lives as long as the window. A port that is taken is said in the error strip,
    // and the program runs on without the server; it never picks another port.
    private static async void StartMcp(IClassicDesktopStyleApplicationLifetime desktop, MainWindow window)
    {
        ScanMcpServer server;
        try
        {
            server = await ScanMcpServer.StartAsync(window, ScanMcpServer.DefaultPort);
        }
        catch (InvalidOperationException ex)
        {
            window.ShowMcp("MCP off", ex.Message);
            return;
        }

        window.ShowMcp("MCP 127.0.0.1:" + ScanMcpServer.DefaultPort, null);
        desktop.Exit += (_, _) => Task.Run(() => server.DisposeAsync().AsTask()).Wait(TimeSpan.FromSeconds(3));
    }

    // The theme picker applies and saves at once.
    private static void SaveTheme(string choice) => UiSettings.Instance.SaveTheme(choice);
}
