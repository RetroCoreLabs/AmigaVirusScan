//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using AmigaVirusScan.Core;
using RetroFrame.Storage;

namespace AmigaVirusScan.Cli;

/// <summary>
/// Entry point of the command-line program.
/// </summary>
public static class Program
{
    /// <summary>
    /// Runs the command named by the arguments.
    /// </summary>
    /// <param name="args">
    /// The command line.
    /// </param>
    /// <returns>
    /// 0 = nothing harmful found, 1 = a virus or suspicious boot code found, 2 = an error.
    /// </returns>
    public static int Main(string[] args)
    {
        // The same data folder as the window program, so the virus library is downloaded once for both.
        // When the user has moved that folder to a drive that is not there now, nothing may be made in it.
        // A script can name another folder.
        string? library = Environment.GetEnvironmentVariable(CliApp.LibraryVariable);
        AppFolders folders = AppFolders.For("AmigaVirusScan");
        if (string.IsNullOrEmpty(library))
        {
            library = folders.State == HomeState.Missing ? null : XvsPackage.FolderIn(folders.Home);
        }

        string? log = Environment.GetEnvironmentVariable(CliApp.LogVariable);
        CliApp app = new(Console.Out, Console.Error, useColour: !Console.IsOutputRedirected, library)
        {
            Log = new ChangeLog(string.IsNullOrEmpty(log) ? folders.Logs : log),
        };
        return app.Run(args);
    }
}
