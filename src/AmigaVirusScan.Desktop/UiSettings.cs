//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.Text.Json;
using RetroFrame.Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// What the window program remembers between runs: the theme, where the window was, and the
/// choices on the Settings page. One small JSON file, <c>ui-settings.json</c>, in the settings folder.
/// </summary>
internal sealed class UiSettings
{
    private const string FileName = "ui-settings.json";

    private static readonly JsonSerializerOptions s_json = new JsonSerializerOptions { WriteIndented = true };

    private static UiSettings? s_instance;

    /// <summary>
    /// Says that a theme choice is in use but is not in the settings file.
    /// </summary>
    /// <param name="message">
    /// What went wrong, fit to show.
    /// </param>
    public delegate void SaveFailed(string message);

    /// <summary>
    /// Occurs when a theme choice could not be saved, so the window can say so.
    /// </summary>
    public static event SaveFailed? ThemeNotSaved;

    /// <summary>
    /// Gets the one settings object, read from the file the first time it is asked for.
    /// </summary>
    public static UiSettings Instance => s_instance ??= Load();

    /// <summary>
    /// Gets or sets the file the tests use instead of the user's real one. Set before the program
    /// starts: a test that changes the theme would otherwise save into the user's own settings.
    /// </summary>
    internal static string? FileForTests { get; set; }

    /// <summary>
    /// Gets or sets RetroFrame's theme choice (mode, themes, tab style, in one string).
    /// </summary>
    public string? Theme { get; set; }

    /// <summary>
    /// Gets or sets where the main window was and how big.
    /// </summary>
    public WindowPlacement MainWindow { get; set; } = new();

    /// <summary>
    /// Gets or sets the side panel's state: open, narrow strip or hidden.
    /// </summary>
    public SidePanelState SidePanel { get; set; }

    /// <summary>
    /// Gets or sets the side panel's width when open.
    /// </summary>
    public double SidePanelWidth { get; set; } = AppFrame.OpenWidth;

    /// <summary>
    /// Gets or sets a value indicating whether a folder that is added is searched with its sub-folders.
    /// </summary>
    public bool IncludeSubFolders { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether a repair first saves the old boot block beside the
    /// image as <c>name.bootblock.bak</c>.
    /// </summary>
    public bool KeepBackup { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether a scan checks the files on a disk too, and not only its boot block.
    /// </summary>
    public bool CheckFiles { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the user has answered the first start's question about
    /// downloading the Amiga virus library. It is asked once.
    /// </summary>
    public bool AskedForLibrary { get; set; }

    /// <summary>
    /// Gets or sets the folder the "add disk images" picker was last used in.
    /// </summary>
    public string? LastImageFolder { get; set; }

    /// <summary>
    /// Gets or sets the folder a boot block file was last read from or saved to.
    /// </summary>
    public string? LastBootBlockFolder { get; set; }

    /// <summary>
    /// Gets or sets the folder that files of a disk were last copied to.
    /// </summary>
    public string? LastCopyFolder { get; set; }

    /// <summary>
    /// Forgets the loaded settings, so the next <see cref="Instance"/> reads the file again. For tests.
    /// </summary>
    internal static void Forget() => s_instance = null;

    /// <summary>
    /// Keeps a theme choice and saves it at once. A failure is told through <see cref="ThemeNotSaved"/>.
    /// </summary>
    /// <param name="choice">
    /// RetroFrame's theme choice in one string.
    /// </param>
    public void SaveTheme(string choice)
    {
        Theme = choice;
        try
        {
            Write();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ThemeNotSaved?.Invoke("The theme is in use, but the choice could not be saved for the next start: " + ex.Message);
        }
    }

    /// <summary>
    /// Saves the settings. A failure is ignored: used where there is nobody to tell (window placement at exit).
    /// </summary>
    public void Save()
    {
        try
        {
            Write();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Losing the window's place is not worth stopping the program's exit for. The Settings
            // page does NOT come through here: it calls Write() and shows the error.
        }
    }

    /// <summary>
    /// Writes the settings file.
    /// </summary>
    /// <exception cref="IOException">
    /// The file could not be written.
    /// </exception>
    /// <exception cref="UnauthorizedAccessException">
    /// The file may not be written.
    /// </exception>
    public void Write()
    {
        string path = FilePath();
        string? folder = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(folder))
        {
            Directory.CreateDirectory(folder);
        }

        File.WriteAllText(path, JsonSerializer.Serialize(this, s_json));
    }

    private static string FilePath() => FileForTests ?? Path.Combine(AppFiles.Folders.Settings, FileName);

    private static UiSettings Load()
    {
        string path = FilePath();
        if (!File.Exists(path))
        {
            // First run: the defaults.
            return new UiSettings();
        }

        try
        {
            return JsonSerializer.Deserialize<UiSettings>(File.ReadAllText(path), s_json) ?? new UiSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            // A settings file that cannot be read gives the defaults; the file is replaced at the next save.
            return new UiSettings();
        }
    }
}
