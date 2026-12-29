//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless.NUnit;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NUnit.Framework;
using RetroFrame.Avalonia.Controls;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// The Directory tree in the side panel: the disks in the list by their address.
/// </summary>
[TestFixture]
public sealed class DirectoryTreeTests
{
    [AvaloniaTest]
    public void Only_folders_with_listed_disks_are_in_the_tree()
    {
        using WindowHost host = Host();
        Directory.CreateDirectory(Path.Combine(host.Folder, "Empty"));
        Directory.CreateDirectory(Path.Combine(host.Folder, "Games", "Old"));
        File.WriteAllText(Path.Combine(host.Folder, "Empty", "readme.txt"), "no disk");
        host.WriteClean("a.adf");
        host.WriteClean(Path.Combine("Games", "Old", "b.adf"));

        host.Window.RunCommand("ui.directory.show");
        Assert.That(host.Window.DirectoryTop, Is.Empty, "nothing is added yet");

        host.Add(host.Folder);

        Assert.That(host.Window.DirectoryTop, Has.Count.EqualTo(1));
        DirectoryNode top = host.Window.DirectoryTop[0];
        Assert.That(top.Name, Is.EqualTo(host.Folder), "the top line is the full address");
        Assert.That(top.Note, Is.EqualTo("2 disks, 2 not scanned"));
        Assert.That(top.IsExpanded, Is.True);
        Assert.That(Names(top), Is.EqualTo(new[] { "Games", "a.adf" }));
        Assert.That(Names(top.Children[0].Children[0]), Is.EqualTo(new[] { "b.adf" }));
        Assert.That(top.Children[1].Children, Is.Empty, "the files are known after the scan");
    }

    [AvaloniaTest]
    public void After_a_scan_a_disk_opens_to_its_files_and_each_can_be_selected()
    {
        using WindowHost host = Host();
        string path = host.WriteFloppyWithFiles("bad.adf", infected: true);
        host.Window.RunCommand("ui.directory.show");
        host.Scan(host.Folder);

        DirectoryNode disk = host.Window.DirectoryTop[0].Children[0];
        Assert.That(host.Window.DirectoryTop[0].Note, Is.EqualTo("1 disk, 1 with a virus"));
        Assert.That(host.Window.DirectoryTop[0].IsFault, Is.True);
        Assert.That(disk.Note, Is.EqualTo("VIRUS, 2 infected files"));
        Assert.That(Names(disk), Is.EqualTo(new[] { "C", "ReadMe" }));
        Assert.That(Names(disk.Children[0]), Is.EqualTo(new[] { "Copy", "Dir", "List" }));
        Assert.That(disk.Children[0].Note, Is.EqualTo("2 infected files"));

        host.Window.Commands["ui.directory.select"].Invoke([path + "/C/Dir"]);
        Dispatcher.UIThread.RunJobs();

        Assert.That(host.Window.SelectedNode!.Note, Is.EqualTo("Example Virus"));
        Assert.That(disk.IsExpanded, Is.True, "the way to the file is open");
        Assert.That(Detail(host), Does.Contain("/C/Dir").And.Contain("3 bytes").And.Contain(path));
        Assert.That(host.Window.SelectedRow!.Path, Is.EqualTo(path), "the disk the file is on");
        Assert.That(LineOnScreen(host, "Dir"), Is.True);
    }

    [AvaloniaTest]
    public void The_tree_is_in_the_side_panel_and_the_list_stays_on_screen()
    {
        using WindowHost host = Host();
        host.WriteClean("a.adf");
        host.Add(host.Folder);

        TreeView tree = host.Window.FindDescendantOfType<TreeView>()!;
        DataGrid list = host.Window.FindDescendantOfType<DataGrid>()!;
        Rect panel = InWindow(host, host.Window.FindDescendantOfType<Border>(false, b => b.Name == "SidePanelHost")!);
        Rect rows = InWindow(host, host.Window.FindDescendantOfType<SideNavItem>(false, r => r.Key == "Unreadable")!);
        Assert.That(tree.IsEffectivelyVisible && list.IsEffectivelyVisible, Is.True, "both at once");
        Assert.That(panel.Contains(InWindow(host, tree)), Is.True, "inside the side panel");
        Assert.That(InWindow(host, tree).Top, Is.GreaterThanOrEqualTo(rows.Bottom), "under the rows of DISKS");
        Assert.That(LineOnScreen(host, "a.adf"), Is.True);

        host.Window.RunCommand("ui.sidepanel.set", "narrow");
        Assert.That(tree.IsEffectivelyVisible, Is.False, "the strip has no room for it");
        host.Window.RunCommand("ui.directory.show");
        Assert.That(tree.IsEffectivelyVisible, Is.True);
    }

    [AvaloniaTest]
    public void In_the_smallest_window_the_tree_keeps_its_room()
    {
        using WindowHost host = Host();
        host.WriteClean("a.adf");
        host.Add(host.Folder);

        host.Window.Width = host.Window.MinWidth;
        host.Window.Height = host.Window.MinHeight;
        Dispatcher.UIThread.RunJobs();

        TreeView tree = host.Window.FindDescendantOfType<TreeView>()!;
        Rect panel = InWindow(host, host.Window.FindDescendantOfType<Border>(false, b => b.Name == "SidePanelHost")!);
        Assert.That(tree.Bounds.Height, Is.GreaterThan(120));
        Assert.That(InWindow(host, tree).Bottom, Is.LessThanOrEqualTo(panel.Bottom));
    }

    [AvaloniaTest]
    public void The_list_and_the_tree_have_one_selection()
    {
        using WindowHost host = Host();
        string a = host.WriteClean("a.adf");
        string b = host.WriteSuspicious("b.adf");
        host.Scan(host.Folder);

        host.Window.Commands["ui.disk.select"].Invoke([b]);
        Assert.That(host.Window.SelectedNode!.Address, Is.EqualTo(b), "picked in the list");

        host.Window.Commands["ui.directory.select"].Invoke([a]);
        Assert.That(host.Window.SelectedRow!.Path, Is.EqualTo(a), "picked in the tree");
        Assert.That(Detail(host), Does.Contain(a));

        host.Window.Commands["ui.directory.select"].Invoke([host.Folder]);
        Assert.That(host.Window.SelectedRow, Is.Null, "a folder is not a disk, so Repair has nothing to act on");
        Assert.That(Detail(host), Does.Contain("2 disks"));
    }

    [AvaloniaTest]
    public void A_disk_that_the_list_hides_is_shown_when_it_is_picked_in_the_tree()
    {
        using WindowHost host = Host();
        string a = host.WriteClean("a.adf");
        host.WriteSuspicious("b.adf");
        host.Scan(host.Folder);
        host.Window.RunCommand("ui.filter.set", "Suspicious");
        Assert.That(host.Window.ShownRows, Has.Count.EqualTo(1));

        host.Window.Commands["ui.directory.select"].Invoke([a]);

        Assert.That(host.Window.ShownRows, Has.Count.EqualTo(2));
        Assert.That(host.Window.SelectedRow!.Path, Is.EqualTo(a));
        Assert.That(host.Window.SelectedNode!.Address, Is.EqualTo(a));
    }

    [AvaloniaTest]
    public void Picking_a_disk_in_the_list_does_not_open_a_closed_folder()
    {
        using WindowHost host = Host();
        host.WriteClean("a.adf");
        string b = host.WriteClean("b.adf");
        host.Scan(host.Folder);
        host.Window.Commands["ui.directory.expand"].Invoke([host.Folder, "closed"]);

        host.Window.Commands["ui.disk.select"].Invoke([b]);

        Assert.That(host.Window.DirectoryTop[0].IsExpanded, Is.False);
        Assert.That(host.Window.SelectedRow!.Path, Is.EqualTo(b));
    }

    [AvaloniaTest]
    public void A_scan_keeps_open_lines_open_and_the_selected_line_selected()
    {
        using WindowHost host = Host();
        string path = host.WriteFloppyWithFiles("bad.adf", infected: true);
        host.Window.RunCommand("ui.directory.show");
        host.Scan(host.Folder);
        host.Window.Commands["ui.directory.select"].Invoke([path + "/C/Dir"]);

        host.Window.RunCommand("ui.scan.again");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end");

        Assert.That(host.Window.SelectedNode!.Address, Is.EqualTo(path + "/C/Dir"));
        Assert.That(host.Window.DirectoryTop[0].Children[0].Children[0].IsExpanded, Is.True);

        host.Window.Commands["ui.directory.expand"].Invoke([host.Folder, "closed"]);
        host.Window.RunCommand("ui.scan.again");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end");
        Assert.That(host.Window.DirectoryTop[0].IsExpanded, Is.False, "closed by hand stays closed");
    }

    [AvaloniaTest]
    public void A_folder_is_scanned_and_removed_as_a_whole()
    {
        using WindowHost host = Host();
        string games = Path.Combine(host.Folder, "Games");
        Directory.CreateDirectory(games);
        host.WriteClean("a.adf");
        string b = host.WriteClean(Path.Combine("Games", "b.adf"));
        host.WriteClean(Path.Combine("Games", "c.adf"));
        host.Add(host.Folder);

        host.Window.Commands["ui.directory.select"].Invoke([games]);
        host.Window.RunCommand("ui.directory.scan");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end");
        Assert.That(host.Window.DirectoryTop[0].Note, Is.EqualTo("3 disks, 1 not scanned"));

        host.Window.RunCommand("ui.disk.remove");
        Assert.That(host.Window.Rows, Has.Count.EqualTo(1));
        Assert.That(Names(host.Window.DirectoryTop[0]), Is.EqualTo(new[] { "a.adf" }), "no empty folder is left behind");
        Assert.That(File.Exists(b), Is.True);
    }

    [AvaloniaTest]
    public void A_folder_inside_one_that_was_added_is_not_a_top_line_too()
    {
        using WindowHost host = Host();
        string games = Path.Combine(host.Folder, "Games");
        Directory.CreateDirectory(games);
        host.WriteClean("a.adf");
        host.WriteClean(Path.Combine("Games", "b.adf"));
        host.Window.RunCommand("ui.directory.show");

        host.Add(games);
        Assert.That(host.Window.DirectoryTop[0].Address, Is.EqualTo(games));

        host.Add(host.Folder);
        Assert.That(host.Window.DirectoryTop, Has.Count.EqualTo(1));
        Assert.That(Names(host.Window.DirectoryTop[0]), Is.EqualTo(new[] { "Games", "a.adf" }));
    }

    // Only the lines on screen exist as controls, so a line far down must be brought into view when it is selected.
    [AvaloniaTest]
    public void A_line_far_down_is_scrolled_into_view_when_it_is_selected()
    {
        using WindowHost host = Host();
        string last = string.Empty;
        for (int i = 0; i < 300; i++)
        {
            last = Path.Combine(host.Folder, "disk" + i.ToString("D3") + ".adf");
            File.WriteAllBytes(last, [1]);
        }

        host.Window.RunCommand("ui.directory.show");
        host.Add(host.Folder);
        Assert.That(LineOnScreen(host, "disk299.adf"), Is.False);

        host.Window.Commands["ui.directory.select"].Invoke([last]);
        Dispatcher.UIThread.RunJobs();

        TreeViewItem? line = SelectedLine(host);
        Assert.That(line, Is.Not.Null, "the selected line is on screen and drawn as selected");
        Assert.That(((DirectoryNode)line!.DataContext!).Address, Is.EqualTo(last));
    }

    internal static TreeViewItem? SelectedLine(WindowHost host)
    {
        TreeView tree = host.Window.FindDescendantOfType<TreeView>()!;
        TreeViewItem? line = tree.FindDescendantOfType<TreeViewItem>(false, t => t.IsSelected);
        if (line == null)
        {
            return null;
        }

        double top = line.TranslatePoint(default, tree)!.Value.Y;
        return top >= 0 && top < tree.Bounds.Height ? line : null;
    }

    [AvaloniaTest]
    [Platform("Win", Reason = "only Windows has drive letters")]
    public void A_disk_on_a_drive_that_is_not_there_is_named_as_not_connected_and_the_rest_is_scanned()
    {
        string? letter = null;
        for (char c = 'Z'; c > 'C' && letter == null; c--)
        {
            letter = Directory.Exists(c + @":\") ? null : c + @":\";
        }

        using WindowHost host = Host();
        string here = host.WriteClean("a.adf");
        host.Add(here, letter + "Gone.adf");
        host.Window.RunCommand("ui.scan.start");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end");
        host.Window.RunCommand("ui.directory.show");

        host.Window.Commands["ui.directory.select"].Invoke([letter + "Gone.adf"]);
        Assert.That(Detail(host), Does.Contain("Not connected: " + letter));
        host.Window.Commands["ui.directory.select"].Invoke([here]);
        Assert.That(host.Window.SelectedNode!.Note, Is.EqualTo("CLEAN"));
    }

    // Built from paths alone: no network is touched. Drive letters and such addresses are there on Windows only.
    [Test]
    [Platform("Win")]
    public void Network_folders_and_drives_are_top_lines_of_their_own()
    {
        DiskRow[] rows =
        [
            new DiskRow(@"\\server\share\Amiga\Games\a.adf"),
            new DiskRow(@"D:\b.adf"),
            new DiskRow(@"\\server\share\Amiga 2\c.adf"),
        ];

        List<DirectoryNode> top = DirectoryNode.Build(rows, [@"\\server\share\Amiga", @"D:\", @"\\server\share\Amiga 2"]);

        Assert.That(top, Has.Count.EqualTo(3));
        Assert.That(top[0].Name, Is.EqualTo(@"D:\"), "drives come before network addresses");
        Assert.That(top[0].Children[0].Name, Is.EqualTo("b.adf"));
        Assert.That(top[1].Name, Is.EqualTo(@"\\server\share\Amiga"));
        Assert.That(top[1].Children[0].Children[0].Address, Is.EqualTo(@"\\server\share\Amiga\Games\a.adf"));
        Assert.That(top[2].Name, Is.EqualTo(@"\\server\share\Amiga 2"), "a name that starts the same is not inside it");
    }

    [Test]
    [Platform("Linux,MacOsX")]
    public void Folders_below_the_root_are_top_lines_of_their_own()
    {
        DiskRow[] rows = [new DiskRow("/media/usb/Amiga/Games/a.adf"), new DiskRow("/b.adf"), new DiskRow("/media/usb/Amiga 2/c.adf")];

        List<DirectoryNode> top = DirectoryNode.Build(rows, ["/media/usb/Amiga", "/", "/media/usb/Amiga 2"]);

        Assert.That(top, Has.Count.EqualTo(1), "everything is below the root");
        Assert.That(top[0].Name, Is.EqualTo("/"));
        List<DiskRow> disks = [];
        top[0].AddDisks(disks);
        Assert.That(disks, Is.EquivalentTo(rows));
    }

    [AvaloniaTest]
    [Platform("Linux")]
    public void Two_images_that_differ_in_letter_case_are_two_disks()
    {
        using WindowHost host = new WindowHost();
        host.Scan(host.WriteFloppyWithNames("games.adf", "One"), host.WriteSuspicious("Games.adf"));
        Assert.That(host.Window.Rows, Has.Count.EqualTo(2));
        Assert.That(host.Window.Rows[0].VerdictWord, Is.Not.EqualTo(host.Window.Rows[1].VerdictWord));
    }

    [AvaloniaTest]
    public void The_tree_can_be_listed()
    {
        using WindowHost host = Host();
        string path = host.WriteFloppyWithFiles("bad.adf", infected: true);
        host.Scan(host.Folder);

        Assert.That(host.Window.Commands["ui.directory.list"].Invoke([null]), Does.Contain(host.Folder).And.Contain("1 with a virus"));
        Assert.That(host.Window.Commands["ui.directory.list"].Invoke([path + "/C"]), Does.Contain(path + "/C/Dir\tExample Virus"));
    }

    // A measurement, not a check: how long the tree takes with a real collection. The images are only read.
    [AvaloniaTest]
    [Explicit("run by name with AMIGAVIRUSSCAN_COLLECTION set to a folder of disk images")]
    public void Time_with_a_collection()
    {
        string folder = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_COLLECTION")!;
        using WindowHost host = Host();
        host.Add(folder);
        host.Window.RunCommand("ui.scan.start");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end", 120);

        Time("select last disk in the list", () => host.Window.Commands["ui.disk.select"].Invoke([host.Window.Rows[^1].Path]));
        Time("select first disk in the tree", () => host.Window.Commands["ui.directory.select"].Invoke([host.Window.Rows[0].Path]));
        Time("one group", () => host.Window.RunCommand("ui.filter.set", "Virus"));
        Time("remove a disk (builds the tree again)", () => host.Window.RunCommand("ui.disk.remove"));
        TestContext.Out.WriteLine(host.Window.Rows.Count + " disks, " + host.Window.DirectoryTop[0].Children.Count + " lines below the top");
    }

    private static void Time(string what, Action action)
    {
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        action();
        Dispatcher.UIThread.RunJobs();
        TestContext.Out.WriteLine(what + ": " + System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalMilliseconds.ToString("F0") + " ms");
    }

    [AvaloniaTest]
    public void A_disk_image_in_an_archive_is_one_line_with_its_files_below()
    {
        using WindowHost host = Host();
        host.Scan(host.WriteArchive("bad.lha", infected: true), host.WriteArchive("good.lha", infected: false));

        DirectoryNode bad = DirectoryNode.Build(host.Window.Rows, [host.Folder])[0].Children[0].Children[0];
        Assert.That(Names(bad), Is.EqualTo(new[] { "Disk.1", "Game.slave", "ReadMe" }));
        Assert.That(Names(bad.Children[0]), Is.EqualTo(new[] { "C", "ReadMe" }));
        Assert.That(bad.Children[0].IsFault, Is.True);
        Assert.That(bad.Children[0].Children[0].Children[1].Report(), Does.Contain("lies in an archive or in a disk image"));

        DirectoryNode good = DirectoryNode.Build(host.Window.Rows, [host.Folder])[0].Children[1].Children[0];
        Assert.That(good.Children[0].IsGood, Is.True);
        Assert.That(good.Children[0].Report(), Does.Contain("This file was opened"));
    }

    // Deep down in the last of several disks: the tree opens the lines above it and scrolls to it.
    [AvaloniaTest]
    [TestCase(12)]
    [TestCase(250)]
    public void A_file_deep_in_an_archive_is_scrolled_into_view_when_it_is_picked(int disks)
    {
        using WindowHost host = Host();
        host.WriteFloppyWithFiles("a.adf", infected: true);
        for (int i = 0; i < disks; i++)
        {
            File.WriteAllBytes(Path.Combine(host.Folder, "b" + i.ToString("D3") + ".adf"), [1]);
        }

        string path = host.WriteArchive("z.lha", infected: true);
        host.Scan(host.Folder);
        host.Window.Commands["ui.directory.select"].Invoke([Path.Combine(host.Folder, "a.adf") + "/C/Dir"]);

        host.Window.Commands["ui.directory.select"].Invoke([path + "/Game/Disk.1/C/Dir"]);

        Dispatcher.UIThread.RunJobs();
        TreeViewItem? line = SelectedLine(host);
        Assert.That(line, Is.Not.Null, "the selected line is on screen and drawn as selected");
        Assert.That(((DirectoryNode)line!.DataContext!).Address, Does.EndWith("/Game/Disk.1/C/Dir"));
    }

    private static WindowHost Host()
    {
        WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        return host;
    }

    private static string[] Names(DirectoryNode node)
    {
        string[] names = new string[node.Children.Count];
        for (int i = 0; i < names.Length; i++)
        {
            names[i] = node.Children[i].Name;
        }

        return names;
    }

    internal static Rect InWindow(WindowHost host, Control control)
        => new Rect(control.TranslatePoint(default, host.Window)!.Value, control.Bounds.Size);

    private static string? Detail(WindowHost host)
        => host.Window.FindDescendantOfType<SelectableTextBlock>(false, t => t.Name == "DetailText")!.Text;

    private static bool LineOnScreen(WindowHost host, string text)
        => host.Window.FindDescendantOfType<TreeView>()!.FindDescendantOfType<TextBlock>(false, t => t.Text == text && t.IsEffectivelyVisible) != null;
}
