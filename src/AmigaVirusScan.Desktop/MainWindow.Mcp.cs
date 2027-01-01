//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using AmigaVirusScan.Core;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

// What the MCP server inside the program calls: run a command by its tool name, describe what is
// on screen, answer the open question.
public partial class MainWindow
{
    private static readonly JsonSerializerOptions s_stateJson = new JsonSerializerOptions { WriteIndented = true };

    /// <summary>
    /// Runs the command behind an MCP tool. Runs on the window's thread.
    /// </summary>
    /// <param name="tool">
    /// The tool's name: the command's name with underscores for dots.
    /// </param>
    /// <param name="arguments">
    /// The arguments the client gave, by name.
    /// </param>
    /// <returns>
    /// The command's answer; the state of the window when it has none.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Thrown, with a message for the client, when the call cannot be done.
    /// </exception>
    internal string RunForMcp(string tool, IDictionary<string, JsonElement>? arguments)
    {
        string name = tool.Replace('_', '.');
        if (!_commands.TryGetValue(name, out UiCommand? command))
        {
            throw new ArgumentException("There is no tool called " + tool + ".");
        }

        // While a question is on screen the person at the window can do nothing else either.
        if (Dialogs.Open.Count > 0 && name != "ui.state" && name != "ui.dialog.answer")
        {
            DialogWindow open = Dialogs.Open[Dialogs.Open.Count - 1];
            throw new ArgumentException("The question \"" + open.Heading + "\" is open and has to be answered first (ui_state shows it, ui_dialog_answer answers it).");
        }

        string?[] values = new string?[command.Arguments.Length];
        int used = 0;
        for (int i = 0; i < values.Length; i++)
        {
            string argument = command.Arguments[i].TrimEnd('?');
            if (arguments != null && arguments.TryGetValue(argument, out JsonElement value))
            {
                values[i] = value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();
                used++;
            }
            else if (argument.Length == command.Arguments[i].Length)
            {
                throw new ArgumentException("The argument " + argument + " is missing.");
            }
        }

        if (arguments != null && arguments.Count > used)
        {
            throw new ArgumentException(tool + " takes only: " + (values.Length == 0 ? "nothing" : string.Join(", ", command.Arguments)) + ".");
        }

        return command.Invoke(values) ?? State();
    }

    // Presses a button of the newest open question.
    private string? AnswerDialog(string button)
    {
        if (Dialogs.Open.Count == 0)
        {
            throw new ArgumentException("No question is open.");
        }

        DialogWindow open = Dialogs.Open[Dialogs.Open.Count - 1];
        if (!open.Press(button))
        {
            throw new ArgumentException("The question has no button \"" + button + "\". Its buttons: " + string.Join(", ", open.ButtonWords) + ".");
        }

        return null;
    }

    // Everything a person can see in the window, as JSON.
    private string State()
    {
        ThemeManager themes = ThemeManager.Instance;
        JsonArray themeIds = new JsonArray();
        for (int i = 0; i < themes.Themes.Count; i++)
        {
            themeIds.Add(themes.Themes[i].Id);
        }

        JsonArray disks = new JsonArray();
        for (int i = 0; i < _rows.Count; i++)
        {
            DiskRow row = _rows[i];
            JsonObject disk = new JsonObject
            {
                ["path"] = row.Path,
                ["scanned"] = row.IsScanned,
                ["verdict"] = row.VerdictWord,
                ["found"] = row.Found,
                ["needsRepair"] = row.NeedsRepair,
                ["hardDisk"] = row.IsHardDisk,
                ["archive"] = row.IsArchive,
            };
            if (row.Disk != null)
            {
                if (row.Disk.Files == null)
                {
                    disk["filesNote"] = row.Disk.FilesNote;
                }
                else
                {
                    disk["filesChecked"] = row.Disk.Files.FilesChecked;
                    disk["filesScrambledBySaddam"] = row.Disk.Files.Scrambled;
                    disk["filesNotChecked"] = row.Disk.Files.NotChecked.Count;
                    disk["filesDamaged"] = row.Disk.Files.Damaged.Count;
                    JsonArray infected = new JsonArray();
                    for (int f = 0; f < row.InfectedFiles.Count; f++)
                    {
                        infected.Add(new JsonObject { ["path"] = row.InfectedFiles[f].Path, ["virus"] = row.InfectedFiles[f].Check.Name });
                    }

                    disk["infectedFiles"] = infected;
                }
            }

            if (row.Result != null)
            {
                disk["diskType"] = row.Result.DiskType;
                disk["bootable"] = row.Result.Bootable;
                disk["blocksDestroyedByLamerExterminator"] = row.Result.LamerDamagedBlocks.Count;
            }

            disks.Add(disk);
        }

        JsonArray questions = new JsonArray();
        for (int i = 0; i < Dialogs.Open.Count; i++)
        {
            DialogWindow open = Dialogs.Open[i];
            JsonArray buttons = new JsonArray();
            for (int b = 0; b < open.ButtonWords.Count; b++)
            {
                buttons.Add(open.ButtonWords[b]);
            }

            questions.Add(new JsonObject { ["heading"] = open.Heading, ["text"] = open.Text, ["buttons"] = buttons });
        }

        JsonObject? settings = null;
        if (_settingsPage != null)
        {
            settings = new JsonObject
            {
                ["section"] = _settingsPage.Tab.SelectedSection,
                ["subfolders"] = _settingsPage.SubFoldersCheck.IsChecked == true,
                ["backup"] = _settingsPage.BackupCheck.IsChecked == true,
                ["files"] = _settingsPage.FilesCheck.IsChecked == true,
                ["unsavedChanges"] = _settingsPage.HasChanges,
                ["error"] = _settingsPage.Tab.ErrorMessage,
            };
        }

        JsonArray pages = new JsonArray();
        for (int i = 0; i < _pages.Count; i++)
        {
            pages.Add(new JsonObject { ["virus"] = _pages[i].Virus, ["address"] = _pages[i].Address });
        }

        JsonArray tabs = new JsonArray();
        for (int i = 0; i < Tabs.Keys.Count; i++)
        {
            tabs.Add(Tabs.Keys[i]);
        }

        JsonObject? openDisk = null;
        if (CurrentDisk is DiskPage page)
        {
            JsonArray selected = new JsonArray();
            List<DiskItem> chosen = page.SelectedItems();
            for (int i = 0; i < chosen.Count; i++)
            {
                selected.Add(chosen[i].Path);
            }

            openDisk = new JsonObject
            {
                ["path"] = page.Disk.Path,
                ["name"] = page.Disk.Label,
                ["reading"] = page.IsReading,
                ["copying"] = page.IsCopying,
                ["folder"] = page.Folder,
                ["selected"] = selected,
                ["shown"] = page.FileHeading.Text,
                ["note"] = page.FileNote.Text,
                ["view"] = page.IsHex ? "hex" : "text",
                ["virus"] = page.Virus?.Virus,
            };
        }

        JsonObject state = new JsonObject
        {
            ["title"] = Title,
            ["version"] = BuildIdentity.Version,
            ["busy"] = _busy,
            ["status"] = Frame.StatusText,
            ["error"] = Frame.ErrorMessage,
            ["openQuestions"] = questions,
            ["tab"] = Tabs.SelectedKey,
            ["tabs"] = tabs,
            ["openDisk"] = openDisk,
            ["group"] = _filter.ToString(),
            ["selectedInDirectory"] = SelectedNode?.Address,
            ["selectedDisk"] = SelectedRow?.Path,
            ["readAbout"] = pages,
            ["virusLibraryDownloaded"] = XvsPackage.IsIn(AppFiles.LibraryFolder),
            ["disks"] = disks,
            ["settings"] = settings,
            ["sidePanel"] = Frame.SidePanelState.ToString(),
            ["theme"] = new JsonObject
            {
                ["mode"] = themes.Mode.ToString(),
                ["active"] = themes.ActiveThemeId,
                ["tabStyle"] = themes.TabLook.ToString(),
                ["all"] = themeIds,
            },
        };
        return state.ToJsonString(s_stateJson);
    }
}
