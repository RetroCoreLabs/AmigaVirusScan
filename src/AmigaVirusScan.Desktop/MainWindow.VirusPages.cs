//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

// The links to the pages that describe the viruses found: Virus Help Team's Amiga Virus Encyclopedia.
public partial class MainWindow
{
    // More links than this would push the report down; the report names every page.
    private const int MostLinks = 8;

    // The pages of what is selected: a disk's viruses, or the one virus of a file picked in the tree.
    private IReadOnlyList<VirusPage> _pages = [];

    /// <summary>
    /// Opens an address in the web browser.
    /// </summary>
    /// <param name="address">
    /// The address.
    /// </param>
    /// <returns>
    /// False when no browser could be started.
    /// </returns>
    internal delegate Task<bool> OpenInBrowser(Uri address);

    /// <summary>
    /// Sets what opens a web page. The tests put their own here, so that no browser starts.
    /// </summary>
    internal OpenInBrowser Browser { private get; set; }

    /// <summary>
    /// Gets the pages of the viruses in what is selected.
    /// </summary>
    internal IReadOnlyList<VirusPage> SelectedPages => _pages;

    private void SetUpVirusPages() => AddCommand(
        "ui.virus.read",
        "Opens the web page that describes a virus found on the selected disk or in the selected file, in the web browser. Without a name it takes the first one. Answers with the address.",
        ["virus?"],
        v =>
        {
            VirusPage page = PageOf(v[0]);
            Run(() => OpenPageAsync(page));
            return page.Address;
        });

    private VirusPage PageOf(string? virus)
    {
        // On a disk tab it is the file selected there.
        if (CurrentDisk != null)
        {
            return CurrentDisk.Virus is VirusPage page && (string.IsNullOrEmpty(virus) || string.Equals(page.Virus, virus, StringComparison.OrdinalIgnoreCase))
                ? page
                : throw new ArgumentException("The selected file has no virus" + (string.IsNullOrEmpty(virus) ? " with a name." : " " + virus + "."));
        }

        for (int i = 0; i < _pages.Count; i++)
        {
            if (string.IsNullOrEmpty(virus) || string.Equals(_pages[i].Virus, virus, StringComparison.OrdinalIgnoreCase))
            {
                return _pages[i];
            }
        }

        throw new ArgumentException(string.IsNullOrEmpty(virus)
            ? "No virus with a name is selected. Select an infected disk or file first."
            : "The virus " + virus + " is not in what is selected.");
    }

    private async Task OpenPageAsync(VirusPage page)
    {
        if (!await Browser(new Uri(page.Address)))
        {
            SetError("The web browser could not be started. The page is " + page.Address);
        }
    }

    private void ShowPages(IReadOnlyList<VirusPage> pages)
    {
        _pages = pages;
        DetailLinks.Children.Clear();
        for (int i = 0; i < pages.Count && i < MostLinks; i++)
        {
            HyperlinkButton link = new HyperlinkButton
            {
                Content = pages[i].IsOwnPage ? "Read about " + pages[i].Virus : "Look up " + pages[i].Virus + " in the virus index",
                Command = _commands["ui.virus.read"],
                CommandParameter = pages[i].Virus,
            };
            link.Classes.Add("link");
            ToolTip.SetTip(link, "Opens " + pages[i].Address + " in the web browser");
            DetailLinks.Children.Add(link);
        }

        DetailLinks.IsVisible = pages.Count > 0;
    }
}
