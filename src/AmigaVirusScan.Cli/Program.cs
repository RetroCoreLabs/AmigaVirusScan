//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;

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
        CliApp app = new(Console.Out, Console.Error, useColour: !Console.IsOutputRedirected);
        return app.Run(args);
    }
}
