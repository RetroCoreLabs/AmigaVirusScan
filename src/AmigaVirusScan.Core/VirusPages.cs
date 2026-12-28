//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;

namespace AmigaVirusScan.Core;

/// <summary>
/// The page on the web that describes a virus.
/// </summary>
/// <param name="Virus">
/// The name of the virus.
/// </param>
/// <param name="Address">
/// The address of the page.
/// </param>
/// <param name="IsOwnPage">
/// <see langword="true"/> for a page about this virus; <see langword="false"/> when none is known and the
/// address is the encyclopedia's index.
/// </param>
public sealed record VirusPage(string Virus, string Address, bool IsOwnPage);

/// <summary>
/// Leads from the name of a virus to its page in the Amiga Virus Encyclopedia of Virus Help Team.
/// </summary>
/// <remarks>
/// The list of names and addresses is built in, so nothing is read from the web here. It is made by
/// <c>eng/make-virus-pages.py</c>, which also says when a name counts as the same.
/// </remarks>
public static class VirusPages
{
    /// <summary>
    /// The encyclopedia's index: every virus from A to Z.
    /// </summary>
    public const string Index = Folder + "virus.htm";

    private const string Folder = "https://vht-dk.dk/amiga/desc/";

    private static readonly Lazy<Dictionary<(bool Boot, string Name), string>> s_pages = new(Load);

    /// <summary>
    /// Gives the page of a boot block virus.
    /// </summary>
    /// <param name="name">
    /// The name, as the boot block database or the virus library gives it.
    /// </param>
    /// <returns>
    /// Its page, or the index when it has none.
    /// </returns>
    public static VirusPage OfBootBlock(string name) => Find(true, name);

    /// <summary>
    /// Gives the page of a virus found in a file.
    /// </summary>
    /// <param name="name">
    /// The name, as the virus library gives it.
    /// </param>
    /// <returns>
    /// Its page, or the index when it has none.
    /// </returns>
    public static VirusPage OfFile(string name) => Find(false, name);

    /// <summary>
    /// Gives the pages of the viruses on a disk, each virus once.
    /// </summary>
    /// <param name="result">
    /// The scanned disk.
    /// </param>
    /// <returns>
    /// The boot block's virus first, then those in files in the order found; empty for a disk without a virus.
    /// </returns>
    public static IReadOnlyList<VirusPage> Of(DiskScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        List<VirusPage> pages = [];
        if (result.Boot?.Match is DatabaseMatch match && match.Entry.IsVirus)
        {
            pages.Add(OfBootBlock(match.Entry.Name));
        }

        HashSet<string> seen = new(StringComparer.Ordinal);
        for (int i = 0; result.Files is not null && i < result.Files.Infected.Count; i++)
        {
            string name = result.Files.Infected[i].Check.Name;
            if (seen.Add(name))
            {
                pages.Add(OfFile(name));
            }
        }

        return pages;
    }

    private static VirusPage Find(bool boot, string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return s_pages.Value.TryGetValue((boot, name), out string? page)
            ? new VirusPage(name, Folder + page, true)
            : new VirusPage(name, Index, false);
    }

    private static Dictionary<(bool Boot, string Name), string> Load()
    {
        const string Resource = "AmigaVirusScan.Core.Database.virus-pages.txt";
        using Stream stream = typeof(VirusPages).Assembly.GetManifestResourceStream(Resource)
            ?? throw new InvalidDataException("The built-in list " + Resource + " is missing.");
        using StreamReader reader = new(stream);
        Dictionary<(bool Boot, string Name), string> pages = [];
        while (reader.ReadLine() is string line)
        {
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            // Kind, name and page, with tabs between.
            string[] parts = line.Split('\t');
            pages.Add((parts[0] == "boot", parts[1]), parts[2]);
        }

        return pages;
    }
}
