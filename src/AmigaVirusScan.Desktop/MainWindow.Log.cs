//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia.Platform.Storage;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

// The Log tab: what this program and the command line have changed on disk images.
public partial class MainWindow
{
    private const string LogKey = "log";

    private LogPage? _logPage;

    /// <summary>
    /// Gets the open Log page, or null.
    /// </summary>
    internal LogPage? OpenLogPage => _logPage;

    // Asked for each time: the tests, and a user who moves the folders, can change where it is.
    internal static ChangeLog Log => new ChangeLog(AppFiles.Folders.Logs);

    private void SetUpLog()
    {
        AddCommand("ui.log.open", "Opens the Log tab: what was repaired, unscrambled, deleted, renamed or replaced on disk images, the newest first.", OpenLog);
        AddCommand("ui.log.read", "Gives the text of the log of changes, the newest entry first.", [], _ => LogText());
        AddCommand("ui.log.file", "Opens the log file itself in the PC's own text program.", () => Run(OpenLogFileAsync));
    }

    private void OpenLog()
    {
        if (_logPage == null)
        {
            _logPage = new LogPage();
            _logPage.FileButton.Command = _commands["ui.log.file"];
        }

        ShowLog();
        Tabs.Open(LogKey, "Log", _logPage);
        Tabs.SetIcon(LogKey, new ItemTile { Icon = LineIcons.TextPage, Colour = ItemColour.Teal });
        Tabs.SetDetail(LogKey, "Changes to disks");
    }

    // Reads the file again when the tab is open.
    private void ShowLog()
    {
        if (_logPage == null)
        {
            return;
        }

        try
        {
            _logPage.Show(LogText(), Log.FilePath);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            SetError("The log cannot be read: " + error.Message);
        }
    }

    private static string LogText()
    {
        IReadOnlyList<string> entries = Log.Read();
        return entries.Count == 0 ? "Nothing has been changed yet." : string.Join("\n\n", entries);
    }

    private async Task OpenLogFileAsync()
    {
        FileInfo file = new FileInfo(Log.FilePath);
        if (!file.Exists)
        {
            SetError("There is no log file yet: nothing has been changed.");
            return;
        }

        if (!await Launcher.LaunchFileInfoAsync(file))
        {
            SetError("The PC has no program that opens " + file.FullName);
        }
    }
}
