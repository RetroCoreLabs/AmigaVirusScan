//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Globalization;
using AmigaVirusScan.Core;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using RetroFrame.Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// What the About section of Settings says: version, what the program knows, and whose work it uses.
/// </summary>
internal static class AboutProgram
{
    private static readonly Uri s_icon = new("avares://AmigaVirusScan.Desktop/Assets/AmigaVirusScan-512.png");

    /// <summary>
    /// Makes the page.
    /// </summary>
    /// <returns>
    /// A new page.
    /// </returns>
    internal static AboutPage Page()
    {
        using System.IO.Stream icon = AssetLoader.Open(s_icon);
        return new AboutPage(
            MainWindow.AppTitle,
            "Version " + BuildIdentity.Version + (BuildIdentity.Built.Length == 0 ? string.Empty : ", built " + BuildIdentity.Built),
            "Finds viruses in Amiga floppy and hard disk images, and removes them from the boot block of floppies.",
            new Bitmap(icon),
            Groups());
    }

    /// <summary>
    /// Gives the groups below the version.
    /// </summary>
    /// <returns>
    /// What it knows, the credits, and the licence.
    /// </returns>
    internal static AboutGroup[] Groups()
    {
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();
        return
        [
            new AboutGroup("Built on the work of others",
            [
                new AboutLine(
                    "Amiga Bootblock Reader 6.0",
                    "The list of " + Number(database.EntryCount) + " known boot blocks, " + Number(database.VirusCount) + " of them viruses. By Jason and Jordan Smith.",
                    new Uri("https://github.com/jasonthesmith79/AmigaBootBlockReader")),
                new AboutLine(
                    "xvs.library",
                    "Checks the files on a disk. By Georg Wittmann, Alex van Niel and Jan Erik Olausen. It is downloaded from Aminet and is not part of this program.",
                    new Uri(XvsPackage.Page)),
                new AboutLine(
                    "Amiga Virus Encyclopedia",
                    "The pages that describe the viruses. By Virus Help Team Denmark.",
                    new Uri(VirusPages.Index)),
            ]),
            new AboutGroup("This program",
            [
                new AboutLine("Source, guides and new versions", null, new Uri("https://github.com/RetroCoreLabs/AmigaVirusScan")),
                new AboutLine("MIT licence", "Copyright (c) 1985-2026 Ronny Hansen, RetroCore Labs."),
            ]),
        ];
    }

    private static string Number(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
