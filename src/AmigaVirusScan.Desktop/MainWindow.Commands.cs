//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using AmigaVirusScan.Core;
using Avalonia.Controls;
using Avalonia.Input;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

// The named commands of the window. Every menu item, button and key runs one of these, and the
// MCP server offers each one as a tool.
public partial class MainWindow
{
    private readonly Dictionary<string, UiCommand> _commands = new();

    /// <summary>
    /// Gets the window's commands by name.
    /// </summary>
    internal Dictionary<string, UiCommand> Commands => _commands;

    /// <summary>
    /// Runs a command by name, as a menu item or key does.
    /// </summary>
    /// <param name="name">
    /// The command's name.
    /// </param>
    /// <param name="argument">
    /// Its first argument, or null.
    /// </param>
    /// <returns>
    /// False when there is no such command.
    /// </returns>
    internal bool RunCommand(string name, string? argument = null)
    {
        if (!_commands.TryGetValue(name, out UiCommand? command))
        {
            return false;
        }

        command.Execute(argument);
        return true;
    }

    private void SetUpCommands()
    {
        // Disks and scanning.
        AddCommand(
            "ui.scan.add",
            "Adds a disk image, an archive or a folder of them to the list. Nothing is scanned until ui.scan.start. Without a path it opens the file picker. " +
            "A folder is searched in the background: ui_state says busy until it is done.",
            ["path?"],
            v => AddPath(v[0]),
            whenIdle: true);
        AddCommand("ui.scan.addfolder", "Opens the folder picker; every disk image and archive in the picked folder is added to the list, not scanned.", () => Run(PickFolderAsync), whenIdle: true);
        AddCommand("ui.scan.start", "Scans every disk in the list that is not scanned yet. It runs in the background: ui_state says busy until it is done.", ScanNew, whenIdle: true);
        AddCommand("ui.scan.again", "Reads and scans every file in the list again.", ScanAgain, whenIdle: true);
        AddCommand("ui.scan.clear", "Empties the list. No file is changed.", ClearList, whenIdle: true);
        AddCommand(
            "ui.disk.select",
            "Selects a disk in the list, by full path or by file name. Its details are shown.",
            ["disk"],
            v =>
            {
                SelectRow(FindRow(v[0]!) ?? throw new ArgumentException("There is no disk " + v[0] + " in the list."));
                return null;
            });
        AddCommand("ui.disk.remove", "Takes the selected disk off the list, or every disk below the folder when a folder is selected in the Directory tree. No file is changed.", RemoveSelected, whenIdle: true);
        AddCommand("ui.disk.report", "Gives the full text about the selected disk: verdict, infected files, reasons, what the boot code does, and a hex dump.", [], _ => ReportSelected());
        AddCommand(
            "ui.filter.set",
            "Shows only the disks of one group: All, NotScanned, Virus, Suspicious, Unknown, Known, Clean, NotBootable, NotChecked or Unreadable.",
            ["group"],
            v =>
            {
                if (!Enum.TryParse(v[0], true, out DiskFilter filter) || !Enum.IsDefined(filter))
                {
                    throw new ArgumentException("The group is All, NotScanned, Virus, Suspicious, Unknown, Known, Clean, NotBootable, NotChecked or Unreadable.");
                }

                SetFilter(filter);
                return null;
            });

        AddCommand(
            "ui.library.download",
            "Asks, then downloads the Amiga virus library (xvs.library) from aminet.net. With it the files on a disk are checked too, not only the boot block.",
            () => Run(AskForLibraryAsync),
            whenIdle: true);

        // Repairing. Each opens a question on screen first; none changes a file before the answer.
        AddCommand("ui.repair.start", "Asks, then takes the viruses out of the files on the selected disk and replaces its boot block. The question names every file that is changed or deleted.", () => Run(RepairSelectedAsync), whenIdle: true);
        AddCommand("ui.repair.all", "Asks, then takes the viruses out of the files on every disk in the list, and gives each disk with a virus or suspicious boot code the standard boot block.", () => Run(RepairAllAsync), whenIdle: true);
        AddCommand(
            "ui.bootblock.write",
            "Asks, then writes the 1024 bytes of a file (a backup, or a boot block from a clean copy) onto the selected disk. Without a file it opens the file picker.",
            ["file?"],
            v =>
            {
                string? file = ExistingFile(v[0]);
                Run(() => WriteFromFileAsync(file));
                return null;
            },
            whenIdle: true);
        AddCommand(
            "ui.bootblock.save",
            "Saves the 1024 bytes of the selected disk's boot block to a new file. Without a file name it opens the save window. An existing file named here is not overwritten.",
            ["file?"],
            v =>
            {
                string? file = string.IsNullOrWhiteSpace(v[0]) ? null : Path.GetFullPath(v[0]!);
                Run(() => SaveBootBlockAsync(file));
                return null;
            },
            whenIdle: true);

        // The frame.
        AddCommand(
            "ui.sidepanel.set",
            "Sets the side panel: open, narrow or hidden.",
            ["state"],
            v =>
            {
                if (!Enum.TryParse(v[0], true, out SidePanelState state) || !Enum.IsDefined(state))
                {
                    throw new ArgumentException("The side panel is open, narrow or hidden.");
                }

                Frame.SidePanelState = state;
                return null;
            });
        AddCommand("ui.error.dismiss", "Takes away the error strip.", () => Frame.ErrorMessage = null);
        AddCommand(
            "ui.theme.set",
            "Sets the colour theme by its id and puts it on screen. ui_state lists the ids. Follow Windows is turned off by it.",
            ["theme"],
            v => SetTheme(v[0]!));
        AddCommand(
            "ui.theme.mode",
            "Sets which theme is used: Light, Dark or FollowWindows.",
            ["mode"],
            v =>
            {
                if (!Enum.TryParse(v[0], true, out ThemeMode mode) || !Enum.IsDefined(mode))
                {
                    throw new ArgumentException("The mode is Light, Dark or FollowWindows.");
                }

                ThemeManager.Instance.SetMode(mode);
                return null;
            });
        AddCommand(
            "ui.tabs.style",
            "Sets how page tabs look: TwoLines or Card.",
            ["style"],
            v =>
            {
                if (!Enum.TryParse(v[0], true, out TabLook look) || !Enum.IsDefined(look))
                {
                    throw new ArgumentException("The tab style is TwoLines or Card.");
                }

                ThemeManager.Instance.SetTabLook(look);
                return null;
            });
        AddCommand("ui.settings.open", "Opens the Settings tab.", ["section?"], v =>
        {
            OpenSettings(v[0]);
            return null;
        });
        AddCommand("ui.about.open", "Opens Settings at its About section: version, credits.", () => OpenSettings(SettingsTab.AboutTitle));
        // Closed after this call has returned, so an MCP client that asks for it still gets its answer.
        AddCommand("ui.app.quit", "Closes the program.", () => Dispatcher.Post(Close));

        // What the MCP server needs beyond the menu.
        AddCommand("ui.state", "Says what is on screen: the disks and their verdicts, the selected disk, status, error, open questions, settings.", [], _ => State());
        AddCommand(
            "ui.dialog.answer",
            "Presses a button of the question that is open on screen, by the button's text. ui_state shows the question and its buttons; Cancel is always possible.",
            ["button"],
            v => AnswerDialog(v[0]!));

        SetUpDirectory();
        SetUpVirusPages();
        SetUpDiskTabs();
        GiveCommands(DirectoryMenu.Items);
        GiveCommands(DiskMenu.Items);
        Frame.SettingsCommand = _commands["ui.settings.open"];
        Frame.DismissErrorCommand = _commands["ui.error.dismiss"];
        Frame.ThemePicker.Choices.PickTheme = PickTheme;

        GiveCommands(AppMenu.Items);
        LogButton.Content = LineIcons.Make(LineIcons.TextPage);
        LogButton.Command = _commands["ui.log.open"];
        for (int i = 0; i < ToolButtons.Children.Count; i++)
        {
            if (ToolButtons.Children[i] is Button { Tag: string name } button)
            {
                button.Command = _commands[name];
            }
        }

        KeyDown += OnWindowKeyDown;
    }

    private void AddCommand(string name, string description, UiCommand.Run run, bool whenIdle = false)
        => _commands.Add(name, new UiCommand(name, description, run) { Refused = whenIdle ? WhyBusy : null });

    private void AddCommand(string name, string description, string[] arguments, UiCommand.RunWithArguments run, bool whenIdle = false)
        => _commands.Add(name, new UiCommand(name, description, arguments, run) { Refused = whenIdle ? WhyBusy : null });

    // Why a command that touches the list or a file cannot run now; null when it can.
    private string? WhyBusy() => _busy ? BusyText : null;

    // Gives each menu item the command its Tag names. A name that does not exist throws here, at
    // start, instead of being a menu item that does nothing.
    private void GiveCommands(ItemCollection items)
    {
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is not MenuItem item)
            {
                continue;
            }

            if (item.Tag is string name)
            {
                item.Command = _commands[name];
            }

            GiveCommands(item.Items);
        }
    }

    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        bool control = e.KeyModifiers == KeyModifiers.Control;
        bool controlShift = e.KeyModifiers == (KeyModifiers.Control | KeyModifiers.Shift);
        bool plain = e.KeyModifiers == KeyModifiers.None;

        string? name = e.Key switch
        {
            Key.O when control => "ui.scan.add",
            Key.O when controlShift => "ui.scan.addfolder",
            Key.R when control => "ui.repair.start",
            Key.L when control => "ui.log.open",
            Key.OemComma when control => "ui.settings.open",
            Key.F5 when plain => "ui.scan.again",

            // Delete belongs to the list only: on the Settings tab it must not empty a line of a
            // list that is not even on screen.
            Key.Delete when plain && Tabs.SelectedKey == DisksTab => "ui.disk.remove",

            // On a disk tab only while the list of files has the keyboard.
            Key.F2 when plain && CurrentDisk?.FileGrid.IsKeyboardFocusWithin == true => "ui.browse.rename",
            Key.Delete when plain && CurrentDisk?.FileGrid.IsKeyboardFocusWithin == true => "ui.browse.delete",
            _ => null,
        };

        if (name != null && RunCommand(name))
        {
            e.Handled = true;
        }
    }

    // ui.theme.set: the theme asked for is the theme on screen when this returns, or an error is thrown.
    private string? SetTheme(string id)
    {
        ThemeManager themes = ThemeManager.Instance;
        ThemeDefinition theme = themes.Find(id)
            ?? throw new ArgumentException("There is no theme " + id + ". ui_state lists them.");

        // A pick ends Follow Windows. Say so, because the next change of Windows is then not followed any more.
        bool wasFollowing = themes.IsFollowingWindows;
        themes.SetTheme(theme.Id);
        string? note = null;
        if (wasFollowing && !themes.IsFollowingWindows)
        {
            note = theme.DisplayName + " is picked, so Follow Windows is now off.";
            Frame.StatusText = note;
        }

        if (themes.ActiveThemeId != theme.Id)
        {
            throw new ArgumentException("The theme " + theme.DisplayName + " could not be put in use; "
                + themes.ActiveThemeId + " still is.");
        }

        return note;
    }

    // A click on a theme, in the bottom row's picker or in Settings. Nobody reads an exception from
    // a click, so what went wrong goes in the error strip.
    private void PickTheme(string id)
    {
        try
        {
            _commands["ui.theme.set"].Invoke([id]);
        }
        catch (ArgumentException ex)
        {
            Frame.ErrorMessage = ex.Message;
        }
    }

    // ui.scan.add: with a path it adds that file or folder, without one it opens the picker.
    private string? AddPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            Run(PickFilesAsync);
            return null;
        }

        string full = Path.GetFullPath(path);
        if (!File.Exists(full) && !Directory.Exists(full))
        {
            throw new ArgumentException("Not found: " + path);
        }

        StartAdd(new List<string> { full });
        return null;
    }

    private string ReportSelected()
    {
        DiskRow row = SelectedRow ?? throw new ArgumentException("No disk is selected.");
        return row.Report();
    }

    private static string? ExistingFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string full = Path.GetFullPath(path);
        return File.Exists(full) ? full : throw new ArgumentException("Not found: " + path);
    }
}
