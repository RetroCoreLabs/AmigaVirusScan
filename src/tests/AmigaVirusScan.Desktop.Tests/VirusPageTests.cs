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
using Avalonia.Headless.NUnit;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NUnit.Framework;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// The links to the web pages about the viruses found.
/// </summary>
[TestFixture]
public sealed class VirusPageTests
{
    [AvaloniaTest]
    public void A_click_on_the_link_opens_the_page_of_the_virus()
    {
        using WindowHost host = Host("Saddam 1", out string path, out List<Uri> opened);
        host.Window.Commands["ui.disk.select"].Invoke([path]);
        Dispatcher.UIThread.RunJobs();

        HyperlinkButton link = Link(host)!;
        Assert.That(link.Content, Is.EqualTo("Read about Saddam 1"));
        Assert.That(link.IsEffectivelyVisible, Is.True);
        Assert.That(opened, Is.Empty, "nothing goes to the web before the click");

        link.Command!.Execute(link.CommandParameter);
        Dispatcher.UIThread.RunJobs();
        Assert.That(opened, Is.EqualTo(new[] { new Uri("https://vht-dk.dk/amiga/desc/txt/diskvalidator.htm") }));
    }

    [AvaloniaTest]
    public void A_file_picked_in_the_tree_has_the_link_and_a_clean_one_has_none()
    {
        using WindowHost host = Host("No Such Virus", out string path, out List<Uri> _);

        host.Window.Commands["ui.directory.select"].Invoke([path + "/C/Dir"]);
        Assert.That(Link(host)!.Content, Is.EqualTo("Look up No Such Virus in the virus index"));
        Assert.That(host.Window.Commands["ui.virus.read"].Invoke([null]), Is.EqualTo(VirusPages.Index));

        host.Window.Commands["ui.directory.select"].Invoke([path + "/ReadMe"]);
        Assert.That(Link(host), Is.Null);
        Assert.That(() => host.Window.Commands["ui.virus.read"].Invoke([null]), Throws.ArgumentException);

        host.Window.Commands["ui.directory.select"].Invoke([host.Folder]);
        Assert.That(Link(host), Is.Null);
    }

    [AvaloniaTest]
    public void Without_a_browser_the_address_is_shown()
    {
        using WindowHost host = Host("Saddam 1", out string path, out List<Uri> _);
        host.Window.Browser = _ => Task.FromResult(false);
        host.Window.Commands["ui.disk.select"].Invoke([path]);

        host.Window.Commands["ui.virus.read"].Invoke(["Saddam 1"]);
        Dispatcher.UIThread.RunJobs();

        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("diskvalidator.htm"));
    }

    private static WindowHost Host(string virus, out string path, out List<Uri> opened)
    {
        List<Uri> addresses = new List<Uri>();
        WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary(virus);
        host.Window.Browser = address =>
        {
            addresses.Add(address);
            return Task.FromResult(true);
        };
        path = host.WriteFloppyWithFiles("bad.adf", infected: true);
        host.Scan(host.Folder);
        opened = addresses;
        return host;
    }

    private static HyperlinkButton? Link(WindowHost host) => host.Window.FindDescendantOfType<HyperlinkButton>();
}
