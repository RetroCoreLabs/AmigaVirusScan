//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using AmigaVirusScan.Core;
using RetroFrame.Storage;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// Where the program keeps its own files (settings, the user's themes, logs).
/// </summary>
/// <remarks>
/// Every path comes from RetroFrame's <see cref="AppFolders"/>, the same for every house program:
/// the fixed folder <c>%USERPROFILE%\AmigaVirusScan</c> holds a small pointer file that says where
/// the data folder is (by default that same folder). Read <see cref="Folders"/> each time and do
/// not keep a path: when the user moves the data folder in Settings, the next read follows it.
/// </remarks>
internal static class AppFiles
{
    /// <summary>
    /// The program's name as used for its folders: no space, no group folder.
    /// </summary>
    internal const string AppName = "AmigaVirusScan";

    private static AppFolders? s_folders;

    /// <summary>
    /// Gets or sets the folders. The tests set their own before the program starts.
    /// </summary>
    internal static AppFolders Folders
    {
        get
        {
            if (s_folders == null)
            {
                Prepare(AppFolders.For(AppName));
            }

            return s_folders!;
        }
        set => s_folders = value;
    }

    /// <summary>
    /// Gets a value indicating whether the data folder was moved to a place that is not there now.
    /// </summary>
    internal static bool HomeMissing => Folders.State == HomeState.Missing;

    /// <summary>
    /// Gets the folder the downloaded Amiga virus library is kept in.
    /// </summary>
    internal static string LibraryFolder => XvsPackage.FolderIn(Folders.Home);

    /// <summary>
    /// Makes the folders on disk and takes them into use.
    /// </summary>
    /// <param name="folders">
    /// The folders to use.
    /// </param>
    /// <returns>
    /// The same folders.
    /// </returns>
    internal static AppFolders Prepare(AppFolders folders)
    {
        // Create() returns false when the data folder is missing; it then makes nothing there, and
        // the program asks the user where the folder went before it opens a window.
        folders.Create();
        s_folders = folders;
        return folders;
    }
}
