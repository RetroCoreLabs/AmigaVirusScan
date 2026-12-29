//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

// The page tabs: the disk list (always there), Settings (opens as a tab, closes on Save or Cancel) and a tab for each
// opened disk (MainWindow.DiskTab.cs).
public partial class MainWindow
{
    private const string DisksTab = "disks";

    private const string SettingsKey = "settings";

    private SettingsPage? _settingsPage;

    // True when the Settings tab may close without asking: the user has answered already.
    private bool _leaveSettings;

    // True while the "save changes?" question is on screen, so it is never asked twice at once.
    private bool _askingAboutSettings;

    /// <summary>
    /// Gets the page tabs.
    /// </summary>
    internal PageTabs Tabs { get; } = new PageTabs { PageMargin = new Thickness(12) };

    /// <summary>
    /// Gets the open Settings page, or null.
    /// </summary>
    internal SettingsPage? OpenSettingsPage => _settingsPage;

    private void SetUpTabs()
    {
        // The disk list moves from the frame into the first tab.
        Frame.Work = null;
        Frame.Work = Tabs;
        Tabs.Open(DisksTab, "Disks", DisksPage, pinned: true);
        Tabs.SetIcon(DisksTab, new ItemTile { Icon = LineIcons.DiskPack, Colour = ItemColour.Violet });
        Tabs.MayClose = MayCloseTab;
        Tabs.Closed += OnTabClosed;
        Closing += OnClosingWithSettings;

        AddCommand("ui.tab.show", "Shows a page tab: disks, settings, log, or the tab of an open disk. ui_state lists the tabs.", ["tab"], v =>
        {
            for (int i = 0; i < Tabs.Keys.Count; i++)
            {
                if (string.Equals(Tabs.Keys[i], v[0], FilePaths.Comparison))
                {
                    Tabs.Show(Tabs.Keys[i]);
                    return null;
                }
            }

            throw new ArgumentException("There is no open tab " + v[0] + ".");
        });
        AddCommand("ui.tab.close", "Closes a page tab: settings, log, or the tab of an open disk. ui_state lists the tabs.", ["tab"], v =>
        {
            for (int i = 0; i < Tabs.Keys.Count; i++)
            {
                if (string.Equals(Tabs.Keys[i], v[0], FilePaths.Comparison))
                {
                    Tabs.CloseByUser(Tabs.Keys[i]);
                    return null;
                }
            }

            throw new ArgumentException("There is no open tab " + v[0] + ".");
        });
        SetUpLog();
        AddCommand("ui.settings.save", "Saves the settings and closes their tab.", SaveSettings);
        AddCommand("ui.settings.cancel", "Throws the settings' changes away and closes their tab.", CancelSettings);
        AddCommand(
            "ui.settings.set",
            "Changes a setting on the open Settings tab: subfolders, files (check the files on a disk too) or backup, to on or off. Nothing applies until ui_settings_save.",
            ["setting", "value"],
            SetSetting);
    }

    private void OpenSettings(string? section)
    {
        if (_settingsPage == null)
        {
            _settingsPage = new SettingsPage();
            _settingsPage.Tab.SaveCommand = _commands["ui.settings.save"];
            _settingsPage.Tab.CancelCommand = _commands["ui.settings.cancel"];
            _settingsPage.Tab.ThemeChoices.PickTheme = PickTheme;
            _settingsPage.LibraryButton.Command = _commands["ui.library.download"];
            _leaveSettings = false;
        }

        Tabs.Open(SettingsKey, "Settings", _settingsPage);
        Tabs.SetIcon(SettingsKey, new ItemTile { Icon = LineIcons.Gear, Colour = ItemColour.Slate });
        if (!string.IsNullOrEmpty(section))
        {
            _settingsPage.Tab.SelectedSection = section;
        }
    }

    private void SaveSettings()
    {
        if (_settingsPage != null && _settingsPage.TrySave())
        {
            Tabs.Close(SettingsKey);
        }
    }

    private void CancelSettings()
    {
        _leaveSettings = true;
        Tabs.Close(SettingsKey);
    }

    private string? SetSetting(string?[] values)
    {
        if (_settingsPage == null)
        {
            throw new ArgumentException("The Settings tab is not open. Open it with ui_settings_open.");
        }

        bool on = values[1]!.ToUpperInvariant() switch
        {
            "ON" or "TRUE" or "YES" or "1" => true,
            "OFF" or "FALSE" or "NO" or "0" => false,
            _ => throw new ArgumentException("The value is on or off."),
        };
        CheckBox box = values[0]!.ToUpperInvariant() switch
        {
            "SUBFOLDERS" => _settingsPage.SubFoldersCheck,
            "BACKUP" => _settingsPage.BackupCheck,
            "FILES" => _settingsPage.FilesCheck,
            _ => throw new ArgumentException("The settings are subfolders, files and backup."),
        };
        box.IsChecked = on;
        return null;
    }

    private bool MayCloseTab(string key)
    {
        if (key != SettingsKey || _leaveSettings || _settingsPage is not { HasChanges: true })
        {
            return true;
        }

        _ = AskAboutSettingsAsync(thenClose: false);
        return false;
    }

    private void OnTabClosed(string key)
    {
        if (key == LogKey)
        {
            _logPage = null;
            return;
        }

        if (key != SettingsKey)
        {
            CloseDiskTab(key);
            return;
        }

        _settingsPage = null;
        _leaveSettings = false;
    }

    private void OnClosingWithSettings(object? sender, WindowClosingEventArgs e)
    {
        if (_leaveSettings || _settingsPage is not { HasChanges: true })
        {
            return;
        }

        e.Cancel = true;
        _ = AskAboutSettingsAsync(thenClose: true);
    }

    // Unsaved changes on the Settings tab: Save, Don't save or Cancel.
    private async Task AskAboutSettingsAsync(bool thenClose)
    {
        if (_askingAboutSettings)
        {
            return;
        }

        _askingAboutSettings = true;
        string? answer;
        try
        {
            Tabs.Show(SettingsKey);
            answer = await Dialogs.AskAsync(this, new DialogRequest
            {
                AppName = AppTitle,
                Kind = DialogKind.Question,
                Heading = "Save changes to the settings?",
                Text = "The settings have changes that are not saved.",
                Buttons = ["Save", "Don't save"],
            });
        }
        finally
        {
            _askingAboutSettings = false;
        }

        if (answer == null || _settingsPage == null)
        {
            return;
        }

        if (answer == "Save" && !_settingsPage.TrySave())
        {
            return;
        }

        _leaveSettings = true;
        Tabs.Close(SettingsKey);
        if (thenClose)
        {
            Close();
        }
    }
}
