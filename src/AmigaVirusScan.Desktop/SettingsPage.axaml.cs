//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using AmigaVirusScan.Core;
using Avalonia.Controls;
using Avalonia.Interactivity;
using RetroFrame.Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The Settings tab: Appearance (RetroFrame's), Scanning, Repair, Storage (RetroFrame's) and About.
/// </summary>
/// <remarks>
/// Nothing on the Scanning and Repair sections applies until Save. The theme and the data folder
/// are the exceptions: they apply at once and save themselves.
/// </remarks>
public partial class SettingsPage : UserControl
{
    /// <summary>
    /// The title of the section that shows where the program keeps its files.
    /// </summary>
    internal const string StorageTitle = "Storage";

    // The folders this program uses; the data root of the house programs can hold more.
    private static readonly StorageFolder[] s_folders =
    [
        new StorageFolder("Data folder", folders => folders.Home),
        new StorageFolder("Settings", folders => folders.Settings),
        new StorageFolder("Themes", folders => folders.Themes),
        new StorageFolder("Virus library", folders => XvsPackage.FolderIn(folders.Home)),
        new StorageFolder("Logs", folders => folders.Logs),
    ];

    // True while the boxes are being filled from the saved settings, so that filling them does not
    // count as the user changing something.
    private bool _populating;

    /// <summary>
    /// Initializes a new instance of the <see cref="SettingsPage"/> class, filled from the saved settings.
    /// </summary>
    public SettingsPage()
    {
        InitializeComponent();

        Storage = new StorageSettings(AppFiles.Folders, null, s_folders);
        Tab.Sections.Add(new SettingsSection { Title = StorageTitle, Content = Storage });
        Tab.AboutPage = AboutProgram.Page();

        _populating = true;
        SubFoldersCheck.IsChecked = UiSettings.Instance.IncludeSubFolders;
        BackupCheck.IsChecked = UiSettings.Instance.KeepBackup;
        FilesCheck.IsChecked = UiSettings.Instance.CheckFiles;
        _populating = false;
        ShowLibrary();
    }

    /// <summary>
    /// Shows whether the Amiga virus library is there. Called again after a download.
    /// </summary>
    internal void ShowLibrary()
    {
        bool there = XvsPackage.IsIn(AppFiles.LibraryFolder);
        LibraryText.Text = there
            ? "Files are checked with the Amiga virus library xvs.library " + XvsPackage.TestedVersion + ", which is downloaded."
            : "Checking files needs the Amiga virus library xvs.library, which is not downloaded. Until it is, only boot blocks are checked.";
        LibraryButton.IsVisible = !there;
    }

    /// <summary>
    /// Gets the part that shows, and can move, the folder the program keeps its files in.
    /// </summary>
    internal StorageSettings Storage { get; }

    /// <summary>
    /// Gets a value indicating whether something was changed that is not saved yet.
    /// </summary>
    internal bool HasChanges { get; private set; }

    /// <summary>
    /// Saves the settings: all of them, or none.
    /// </summary>
    /// <returns>
    /// True when saved. False when the file could not be written; the tab then shows why and nothing has changed.
    /// </returns>
    internal bool TrySave()
    {
        UiSettings settings = UiSettings.Instance;
        bool oldSubFolders = settings.IncludeSubFolders;
        bool oldBackup = settings.KeepBackup;
        bool oldFiles = settings.CheckFiles;

        settings.IncludeSubFolders = SubFoldersCheck.IsChecked == true;
        settings.KeepBackup = BackupCheck.IsChecked == true;
        settings.CheckFiles = FilesCheck.IsChecked == true;
        try
        {
            settings.Write();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not saved: the program must not run on with settings the file does not hold.
            settings.IncludeSubFolders = oldSubFolders;
            settings.KeepBackup = oldBackup;
            settings.CheckFiles = oldFiles;
            Tab.ErrorMessage = "The settings were not saved: " + ex.Message;
            return false;
        }

        Tab.ErrorMessage = null;
        HasChanges = false;
        return true;
    }

    private void OnTickChanged(object? sender, RoutedEventArgs e)
    {
        if (!_populating)
        {
            HasChanges = true;
        }
    }
}
