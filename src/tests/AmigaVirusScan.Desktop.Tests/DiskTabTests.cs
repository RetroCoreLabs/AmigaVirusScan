//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.NUnit;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NUnit.Framework;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// The tab with the files of a disk: opening it, going through folders, looking at files, copying and dragging them out.
/// </summary>
[TestFixture]
public sealed class DiskTabTests
{
    [AvaloniaTest]
    public void Enter_opens_the_selected_disk_and_a_second_time_shows_the_same_tab()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteFloppyWithFiles("disk.adf", infected: false);
        host.Add(path);
        host.Window.DiskGrid.Focus();
        host.Window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);

        DiskPage page = Front(host);
        Assert.That(Names(page), Is.EqualTo(new[] { "C", "ReadMe" }), "not scanned first, and folders on top");
        Assert.That(page.Folder, Is.EqualTo("/"));
        Assert.That(host.Window.Tabs.Keys, Has.Count.EqualTo(2));

        host.Window.Commands["ui.browse.folder"].Invoke(["/c"]);
        WindowHost.Until(() => page.Folder == "/C", "the folder");
        host.Window.Commands["ui.tab.show"].Invoke(["disks"]);
        host.Window.RunCommand("ui.disk.open", "disk.adf");
        WindowHost.Until(() => host.Window.CurrentDisk != null, "the tab in front");
        Assert.That(host.Window.CurrentDisk, Is.SameAs(page));
        Assert.That(page.Folder, Is.EqualTo("/C"), "an open tab stays where it was");
    }

    [AvaloniaTest]
    public void A_damaged_folder_says_that_files_are_missing()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteFloppyWithFiles("disk.adf", infected: true);
        byte[] image = File.ReadAllBytes(path);
        image.AsSpan(image.AsSpan().IndexOf("\u0004Copy"u8) / 512 * 512, 512).Clear();
        File.WriteAllBytes(path, image);
        host.Scan(path);
        host.Window.RunCommand("ui.disk.open", "disk.adf");
        WindowHost.Until(() => host.Window.CurrentDisk is { IsReading: false }, "the disk");
        DiskPage page = host.Window.CurrentDisk!;
        Assert.That(page.DamageText.IsVisible, Is.False, "the main folder is complete");

        host.Window.Commands["ui.browse.folder"].Invoke(["/C"]);
        WindowHost.Until(() => page.Folder == "/C", "the folder");
        Assert.That(page.DamageText.IsVisible, Is.True);
        Assert.That(page.DamageText.Text, Does.Contain("Files are missing here"));
        Assert.That(Names(page), Is.EqualTo(new[] { "Dir", "List" }));
    }

    [AvaloniaTest]
    public void Folders_are_opened_by_double_click_and_left_with_Backspace()
    {
        using WindowHost host = new WindowHost();
        DiskPage page = OpenDisk(host, infected: false);

        Point at = CentreOf(host, page, "C");
        host.Window.MouseDown(at, MouseButton.Left);
        host.Window.MouseUp(at, MouseButton.Left);
        host.Window.MouseDown(at, MouseButton.Left);
        host.Window.MouseUp(at, MouseButton.Left);
        WindowHost.Until(() => page.Folder == "/C", "the folder to open");
        Assert.That(Names(page), Is.EqualTo(new[] { "List" }));
        Assert.That(((DiskFolderNode)page.FolderTree.SelectedItem!).Path, Is.EqualTo("/C"), "the tree goes along");
        Assert.That(page.PathText.Text, Is.EqualTo("/C"));

        page.FileGrid.Focus();
        host.Window.KeyPressQwerty(PhysicalKey.Backspace, RawInputModifiers.None);
        WindowHost.Until(() => page.Folder == "/", "the folder above");
        Assert.That(page.SelectedItems()[0].Name, Is.EqualTo("C"), "the folder that was left is selected");
        Assert.That(page.UpButton.IsEnabled, Is.False);

        page.FolderTree.SelectedItem = ((DiskFolderNode)page.FolderTree.Items[0]!).Children[0];
        WindowHost.Until(() => page.Folder == "/C", "the folder picked in the tree");
    }

    // The arrow in front of a folder says that there are folders in it. It must be right from the start and stay so.
    [AvaloniaTest]
    public void The_arrow_of_a_folder_in_the_tree_does_not_change_by_going_into_it()
    {
        using WindowHost host = new WindowHost();
        host.Add(host.WriteFloppyWithNames("disk.adf", "With/Inside/Deep/File", "Without/File"));
        DiskPage page = OpenDisk(host, null);
        WindowHost.Until(() => HasArrow(page, "/With"), "the arrow of the folder with a folder in it");
        WindowHost.Until(() => !HasArrow(page, "/Without"), "no arrow at the folder without one");

        string[] visits = ["/Without", "/With", "/With/Inside", "/With/Inside/Deep", "/With", "/"];
        for (int i = 0; i < visits.Length; i++)
        {
            Task show = page.ShowFolderAsync(visits[i]);
            WindowHost.Until(() => show.IsCompleted, visits[i]);
            Dispatcher.UIThread.RunJobs();
            page.UpdateLayout();
            Assert.That(HasArrow(page, "/With"), Is.True, "With, after going into " + visits[i]);
            Assert.That(HasArrow(page, "/Without"), Is.False, "Without, after going into " + visits[i]);
        }

        WindowHost.Until(() => HasArrow(page, "/With/Inside"), "the arrow one level down");
        Assert.That(HasArrow(page, "/With/Inside/Deep"), Is.False);
    }

    [AvaloniaTest]
    public void The_open_folder_is_marked_in_the_tree_and_scrolled_to()
    {
        using WindowHost host = new WindowHost();
        List<string> files = [];
        for (int i = 10; i < 60; i++)
        {
            files.Add("Folder" + i + "/Inside/File");
        }

        host.Add(host.WriteFloppyWithNames("disk.adf", [.. files]));
        DiskPage page = OpenDisk(host, null);
        Assert.That(Marked(page), Is.EqualTo(new[] { "/" }));

        string[] visits = ["/Folder59", "/Folder59/Inside", "/Folder10", "/"];
        for (int i = 0; i < visits.Length; i++)
        {
            Task show = page.ShowFolderAsync(visits[i]);
            WindowHost.Until(() => show.IsCompleted, visits[i]);
            Dispatcher.UIThread.RunJobs();
            page.UpdateLayout();
            Assert.That(Marked(page), Is.EqualTo(new[] { visits[i] }), "only the open folder");
            Control line = page.FolderTree.TreeContainerFromItem(page.FolderTree.SelectedItem!)!;
            double top = line.TranslatePoint(default, page.FolderTree)!.Value.Y;
            Assert.That(top, Is.InRange(-1, page.FolderTree.Bounds.Height - 20), visits[i] + " is on screen");
        }
    }

    [AvaloniaTest]
    public void A_file_is_shown_as_text_or_hex_and_the_choice_stays()
    {
        using WindowHost host = new WindowHost();
        DiskPage page = OpenDisk(host, infected: false);

        host.Window.Commands["ui.browse.select"].Invoke(["/ReadMe"]);
        WindowHost.Until(() => page.ShownLines.Count > 0, "the file");
        Assert.That(page.IsHex, Is.False, "it looks like text");
        Assert.That(page.ShownLines, Is.EqualTo(new[] { "fine" }));
        Assert.That(page.FileNote.Text, Is.EqualTo("4 bytes"));

        host.Window.RunCommand("ui.browse.view", "hex");
        Assert.That(page.ShownLines[0], Does.StartWith("000000  66 69 6E 65"));
        Assert.That(page.HexChoice.IsChecked, Is.True);
        host.Window.Commands["ui.browse.select"].Invoke(["/C/List"]);
        WindowHost.Until(() => page.Folder == "/C" && page.ShownLines.Count > 0, "the other file");
        Assert.That(page.IsHex, Is.True);
        Assert.That(host.Window.Commands["ui.browse.read"].Invoke([null]), Does.StartWith("000000  66"));
        Assert.That(host.Window.Commands["ui.browse.list"].Invoke([]), Does.StartWith("file\t/C/List\t4\t"));
    }

    [AvaloniaTest]
    public void After_a_scan_the_infected_file_is_red_with_a_link_and_so_is_its_folder()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary("Butonic 3.00");
        DiskPage page = OpenDisk(host, infected: true);
        Assert.That(page.Rows[0].IsInfected, Is.False, "nothing is known before the scan");

        host.Window.RunCommand("ui.scan.start");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan");
        Assert.That(page.Rows[0].Scan, Is.EqualTo("2 infected files"));

        host.Window.Commands["ui.browse.select"].Invoke(["/C/Dir"]);
        WindowHost.Until(() => page.Virus != null, "the file");
        Assert.That(page.ReadAbout.IsVisible, Is.True);
        Assert.That(page.ReadAbout.Content, Is.EqualTo("Read about Butonic 3.00"));
        Uri? opened = null;
        host.Window.Browser = address =>
        {
            opened = address;
            return Task.FromResult(true);
        };
        host.Window.RunCommand("ui.virus.read");
        Assert.That(opened!.AbsoluteUri, Is.EqualTo(VirusPages.OfFile("Butonic 3.00").Address));

        using JsonDocument state = JsonDocument.Parse(host.Window.RunForMcp("ui_state", null));
        JsonElement open = state.RootElement.GetProperty("openDisk");
        Assert.That(open.GetProperty("selected")[0].GetString(), Is.EqualTo("/C/Dir"));
        Assert.That(open.GetProperty("virus").GetString(), Is.EqualTo("Butonic 3.00"));
    }

    // An archive is shown like a disk, with what is in the disk images inside it, and nothing changes it.
    [AvaloniaTest]
    public void An_archive_is_scanned_opened_and_never_changed()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteArchive("game.lha", infected: true);
        byte[] before = File.ReadAllBytes(path);
        host.Add(path);
        Assert.That(host.Window.Rows[0].Kind, Is.EqualTo(ItemKind.ArchiveFile), "by its name, before the scan");
        host.Window.RunCommand("ui.scan.start");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end");

        DiskRow row = host.Window.Rows[0];
        Assert.That(row.DiskType, Is.EqualTo("LhA archive"));
        Assert.That(row.Kind, Is.EqualTo(ItemKind.ArchiveFile));
        Assert.That(row.IsFault, Is.True);
        Assert.That(row.NeedsRepair, Is.False);
        host.Window.RunCommand("ui.repair.start");
        WindowHost.Until(() => !string.IsNullOrEmpty(host.Window.Frame.ErrorMessage), "the message");
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("Archives are only read"));

        // A file inside the disk image is picked in the tree. The tab shows the disk image it is in.
        host.Window.Commands["ui.directory.select"].Invoke([path + "/Game/Disk.1/C/Dir"]);
        host.Window.RunCommand("ui.disk.open");
        DiskPage page = Front(host, "/Game");
        WindowHost.Until(() => page.SelectedItems().Count == 1, "the disk image in the list");
        Assert.That(page.SelectedItems()[0].Path, Is.EqualTo("/Game/Disk.1"));
        Assert.That(page.VirusOf("/Game/ReadMe"), Is.Null);
        Assert.That(page.VirusOf("/Game/Disk.1"), Is.EqualTo("Example Virus"), "copying it is asked about");

        host.Window.RunCommand("ui.browse.delete");
        WindowHost.Until(() => host.Window.Frame.ErrorMessage?.StartsWith("This is an archive", StringComparison.Ordinal) == true, "the message");
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before));
    }

    // Green says that nothing is wrong. A scrambled file has no virus, but it cannot be read on an Amiga.
    [AvaloniaTest]
    public void A_scrambled_file_without_a_virus_is_amber_and_not_green()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithNames("disk.adf", "One", "Two");
        WindowHost.Scramble(path, "fine");
        string fine = host.WriteFloppyWithNames("fine.adf", "One", "Two");
        host.Scan(path, fine);

        DiskRow disk = host.Window.Rows[0];
        Assert.That(disk.NeedsFileRepair, Is.True);
        Assert.That(disk.IsWarning, Is.True, "the disk in the list");
        Assert.That(disk.IsGood, Is.False);
        Assert.That(host.Window.Rows[1].IsWarning, Is.False, "a disk with nothing scrambled stays as it was");

        host.Window.RunCommand("ui.disk.open", "disk.adf");
        DiskPage page = Front(host);
        int scrambled = page.Rows[0].Scanned!.IsScrambled ? 0 : 1;
        Assert.That(page.Rows[scrambled].Scan, Is.EqualTo("No virus, scrambled by the Saddam virus"));
        Assert.That(page.Rows[scrambled].IsWarning, Is.True, "the file in the tab");
        Assert.That(page.Rows[scrambled].IsGood, Is.False);
        Assert.That(page.Rows[1 - scrambled].IsGood, Is.True, "the other file is still green");
    }

    [AvaloniaTest]
    public void A_scrambled_file_is_unscrambled_from_the_menu_of_the_list([Values] bool scanned)
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithNames("disk.adf", "One", "Two");
        byte[] whole = File.ReadAllBytes(path);
        WindowHost.Scramble(path, "fine");
        byte[] scrambled = File.ReadAllBytes(path);
        if (scanned)
        {
            host.Scan(path);
        }
        else
        {
            host.Add(path);
        }

        host.Window.RunCommand("ui.disk.open", "disk.adf");
        DiskPage page = Front(host);
        host.Window.Commands["ui.browse.select"].Invoke(["/One"]);
        WindowHost.Until(() => page.SelectedItems().Count == 1 && !page.IsReading, "the file");
        Assert.That(page.CanHaveScrambled(), Is.True);

        host.Window.RunCommand("ui.browse.unscramble");
        Assert.That(host.Question().Press("Cancel"), Is.True);
        WindowHost.Until(() => Dialogs.Open.Count == 0 && !host.Window.IsBusy, "the question to close");
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(scrambled), "Cancel changes nothing");

        host.Window.RunCommand("ui.browse.unscramble");
        host.Answer(MainWindow.UnscrambleWord);
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(whole));
        Assert.That(File.ReadAllBytes(path + FileRepairer.BackupSuffix), Is.EqualTo(scrambled));
        Assert.That(host.Window.Frame.StatusText, Does.Contain("1 scrambled block put right"));
        Assert.That(MainWindow.Log.Read()[0], Does.Contain(path).And.Contain("/One: unscrambled."));

        page = Front(host);
        Assert.That(host.Window.Rows[0].IsScanned, Is.EqualTo(scanned), "it is scanned again only when it was scanned before");
        Assert.That(page.Rows[0].IsGood, Is.EqualTo(scanned));

        host.Window.Commands["ui.browse.select"].Invoke(["/One"]);
        WindowHost.Until(() => page.SelectedItems().Count == 1 && !page.IsReading, "the file");
        Assert.That(page.CanHaveScrambled(), Is.Not.EqualTo(scanned), "after a scan it is known that there is nothing to do");
        host.Window.RunCommand("ui.browse.unscramble");
        WindowHost.Until(() => !string.IsNullOrEmpty(host.Window.Frame.ErrorMessage), "the message");
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("is not scrambled"));
    }

    [AvaloniaTest]
    public void The_right_button_picks_the_file_and_offers_to_unscramble_only_a_scrambled_one()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithNames("disk.adf", "One", "Two");
        WindowHost.Scramble(path, "fine");
        host.Scan(path);
        host.Window.RunCommand("ui.disk.open", "disk.adf");
        DiskPage page = Front(host);

        for (int i = 0; i < 2; i++)
        {
            DiskFileRow row = page.Rows[i];
            Point at = CentreOf(host, page, row.Name);
            host.Window.MouseDown(at, MouseButton.Right);
            host.Window.MouseUp(at, MouseButton.Right);
            WindowHost.Until(() => page.FileMenu.IsOpen, "the menu");
            Assert.That(page.SelectedItems()[0].Name, Is.EqualTo(row.Name), "the file under the mouse is picked");
            Assert.That(page.UnscrambleItem.IsEffectivelyEnabled, Is.EqualTo(row.Scanned!.IsScrambled), row.Name);
            page.FileMenu.Close();
            WindowHost.Until(() => !page.FileMenu.IsOpen && !page.IsReading, "the menu to close");
        }
    }

    [AvaloniaTest]
    public void F2_renames_and_Delete_deletes_a_file_and_the_log_tells_it()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteFloppyWithNames("disk.adf", "C/Dir", "One", "Two");
        byte[] old = File.ReadAllBytes(path);
        host.Add(path);
        host.Window.RunCommand("ui.disk.open", "disk.adf");
        DiskPage page = Front(host);

        Select(host, page, "/One");
        host.Window.KeyPressQwerty(PhysicalKey.F2, RawInputModifiers.None);
        Assert.That(host.Question().InputText, Is.EqualTo("One"));
        host.Question().InputText = "Uno";
        host.Answer(MainWindow.RenameWord);
        page = Front(host);
        Assert.That(Names(page), Is.EqualTo(new[] { "C", "Two", "Uno" }));
        Assert.That(page.SelectedItems()[0].Name, Is.EqualTo("Uno"), "the renamed file is selected");
        Assert.That(host.Window.Frame.StatusText, Does.StartWith("Renamed One to Uno.").And.Contain("disk.adf.before-change.bak"));
        Assert.That(host.Window.Rows[0].IsScanned, Is.False, "nobody asked for a scan");

        // Only the list of files has the key: elsewhere on the tab it must not delete anything.
        page.FolderTree.Focus();
        host.Window.KeyPressQwerty(PhysicalKey.Delete, RawInputModifiers.None);
        Dispatcher.UIThread.RunJobs();
        Assert.That(Dialogs.Open, Is.Empty);

        host.Window.RunCommand("ui.log.open");
        Assert.That(host.Window.OpenLogPage!.LogBox.Text, Does.Contain(path).And.Contain("/One: renamed to Uno."));
        host.Window.Commands["ui.tab.show"].Invoke(["disk:" + path]);

        Select(host, page, "/Two");
        host.Window.KeyPressQwerty(PhysicalKey.Delete, RawInputModifiers.None);
        Assert.That(host.Question().Heading, Is.EqualTo("Delete Two from disk.adf?"));
        host.Answer(MainWindow.DeleteFilesWord);
        page = Front(host);
        Assert.That(Names(page), Is.EqualTo(new[] { "C", "Uno" }));
        Assert.That(File.ReadAllBytes(path + DiskFileChanger.BackupSuffix), Is.EqualTo(old));
        Assert.That(File.Exists(path + DiskFileChanger.BackupSuffix + ".1"), Is.False, "the first image is kept, and no more");
        Assert.That(host.Window.OpenLogPage!.LogBox.Text, Does.Contain("/Two: deleted."), "the open Log tab goes along");
        Assert.That(host.Window.RunForMcp("ui_log_read", null), Does.Contain("/Two: deleted."));

        host.Window.Commands["ui.tab.close"].Invoke(["log"]);
        Assert.That(host.Window.OpenLogPage, Is.Null);
        host.Window.KeyPressQwerty(PhysicalKey.L, RawInputModifiers.Control);
        Assert.That(host.Window.Tabs.SelectedKey, Is.EqualTo("log"));

        // The button in the bottom row is on screen, with its picture.
        host.Window.Commands["ui.tab.close"].Invoke(["log"]);
        Dispatcher.UIThread.RunJobs();
        Assert.That(host.Window.LogButton.Content, Is.InstanceOf<Avalonia.Controls.Shapes.Path>().With.Property("Data").Not.Null);
        Point middle = new Rect(host.Window.LogButton.Bounds.Size).Center.Transform(host.Window.LogButton.TransformToVisual(host.Window)!.Value);
        host.Window.MouseDown(middle, MouseButton.Left);
        host.Window.MouseUp(middle, MouseButton.Left);
        Assert.That(host.Window.Tabs.SelectedKey, Is.EqualTo("log"));
    }

    [AvaloniaTest]
    public void Folders_are_neither_renamed_nor_deleted_and_Cancel_changes_nothing()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteFloppyWithNames("disk.adf", "C/Dir", "One", "Two");
        byte[] old = File.ReadAllBytes(path);
        host.Add(path);
        host.Window.RunCommand("ui.disk.open", "disk.adf");
        DiskPage page = Front(host);

        string[] commands = ["ui.browse.rename", "ui.browse.delete"];
        for (int i = 0; i < commands.Length; i++)
        {
            Select(host, page, "/C");
            host.Window.Frame.ErrorMessage = null;
            host.Window.RunCommand(commands[i]);
            Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("Folders cannot be"));

            Select(host, page, "/One");
            host.Window.RunCommand(commands[i]);
            host.Answer("Cancel");
        }

        host.Window.Commands["ui.browse.rename"].Invoke(["two"]);
        host.Answer(MainWindow.RenameWord);
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("already"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(old));
        Assert.That(Names(Front(host)), Is.EqualTo(new[] { "C", "One", "Two" }));
    }

    private static void Select(WindowHost host, DiskPage page, string path)
    {
        host.Window.Commands["ui.browse.select"].Invoke([path]);
        WindowHost.Until(() => page.SelectedItems().Count == 1 && page.SelectedItems()[0].Path == path && !page.IsReading, "the file " + path);
        page.FileGrid.Focus();
    }

    [AvaloniaTest]
    public void The_tree_in_the_side_panel_opens_the_disk_at_the_picked_file()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithFiles("disk.adf", infected: true);
        host.Scan(path);
        host.Window.Commands["ui.directory.select"].Invoke([path + "/C/Dir"]);

        host.Window.RunCommand("ui.disk.open");

        DiskPage page = Front(host, "/C");
        Assert.That(page.SelectedItems()[0].Path, Is.EqualTo("/C/Dir"));
    }

    [AvaloniaTest]
    public void Copying_the_whole_disk_asks_about_infected_files_and_about_those_that_are_there()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithFiles("disk.adf", infected: true);
        byte[] before = File.ReadAllBytes(path);
        host.Scan(path);
        DiskPage page = OpenDisk(host, null);
        string target = Path.Combine(host.Folder, "out");
        Directory.CreateDirectory(Path.Combine(target, "disk"));
        File.WriteAllText(Path.Combine(target, "disk", "ReadMe"), "mine");

        host.Window.Commands["ui.browse.copyall"].Invoke([target]);
        Assert.That(host.Question().Heading, Does.Contain("2 files with a virus"));
        Answer(host, MainWindow.LeaveOut);
        Assert.That(host.Question().Heading, Does.Contain("Replace the file"));
        Answer(host, MainWindow.KeepThem);
        WindowHost.Until(() => !page.IsCopying, "the copy");

        Assert.That(File.ReadAllText(Path.Combine(target, "disk", "ReadMe")), Is.EqualTo("mine"));
        Assert.That(File.ReadAllText(Path.Combine(target, "disk", "C", "List")), Is.EqualTo("fine"));
        Assert.That(File.Exists(Path.Combine(target, "disk", "C", "Dir")), Is.False);
        Assert.That(host.Window.Frame.StatusText, Does.StartWith("Copied 1 file (4 bytes)").And.Contain("Left out: 3"));

        host.Window.Commands["ui.browse.copyall"].Invoke([target]);
        Answer(host, MainWindow.CopyAnyway);
        Answer(host, MainWindow.ReplaceThem);
        WindowHost.Until(() => !page.IsCopying, "the second copy");
        Assert.That(File.ReadAllText(Path.Combine(target, "disk", "ReadMe")), Is.EqualTo("fine"));
        Assert.That(File.ReadAllText(Path.Combine(target, "disk", "C", "Dir")), Is.EqualTo("BAD"));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before), "the image is not written to");
    }

    [AvaloniaTest]
    public void Cancel_copies_nothing_and_nothing_selected_is_said()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        host.Scan(host.WriteFloppyWithFiles("disk.adf", infected: true));
        DiskPage page = OpenDisk(host, null);
        string target = Path.Combine(host.Folder, "out");

        host.Window.Commands["ui.browse.copy"].Invoke([target]);
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("Select files"));

        host.Window.Commands["ui.browse.select"].Invoke(["/C/Dir"]);
        WindowHost.Until(() => page.Virus != null, "the file");
        host.Window.Commands["ui.browse.copy"].Invoke([target]);
        Answer(host, "Cancel");
        WindowHost.Until(() => !page.IsCopying, "the end");
        Assert.That(Directory.Exists(target), Is.False);
    }

    [AvaloniaTest]
    public void Names_that_Windows_does_not_take_are_told_after_copying()
    {
        using WindowHost host = new WindowHost();
        host.Add(host.WriteFloppyWithNames("few.adf", "what?", "plain"));
        host.Add(host.WriteFloppyWithNames("many.adf", "a?", "b?", "c?", "d?"));
        string target = Path.Combine(host.Folder, "out");

        host.Window.Commands["ui.disk.open"].Invoke(["few.adf"]);
        DiskPage few = Front(host);
        host.Window.Commands["ui.browse.copyall"].Invoke([target]);
        WindowHost.Until(() => !few.IsCopying, "the copy");
        Assert.That(host.Window.Frame.StatusText, Does.EndWith("does not take them: what? is now what_."));

        host.Window.Commands["ui.disk.open"].Invoke(["many.adf"]);
        WindowHost.Until(() => host.Window.CurrentDisk is DiskPage page && page != few && page.Rows.Count == 4, "the other disk");
        host.Window.Commands["ui.browse.copyall"].Invoke([target]);
        DialogWindow list = host.Question();
        List<string> lines = [];
        List<Visual> parts = [.. list.GetVisualDescendants()];
        for (int i = 0; i < parts.Count; i++)
        {
            if (parts[i] is TextBlock { Text: string text } && text.StartsWith("Name changed", StringComparison.Ordinal))
            {
                lines.Add(text);
            }
        }

        Assert.That(lines, Has.Count.EqualTo(4).And.Contain("Name changed: d? is now d_"));
        Answer(host, "Close");
    }

    // The grid selects one line as soon as the button goes down; all lines that were selected must be dragged.
    [AvaloniaTest]
    public void Dragging_one_of_several_selected_files_takes_them_all()
    {
        using WindowHost host = new WindowHost();
        DiskPage page = OpenDisk(host, infected: false);
        IReadOnlyList<DiskItem>? dragged = null;
        page.DragStarted = (_, items) => dragged = items;
        page.FileGrid.SelectAll();
        Dispatcher.UIThread.RunJobs();
        Point at = CentreOf(host, page, "ReadMe");

        host.Window.MouseDown(at, MouseButton.Left);
        host.Window.MouseMove(at + new Point(2, 1), RawInputModifiers.LeftMouseButton);
        Assert.That(dragged, Is.Null, "a click with a shaking hand is not a drag");
        host.Window.MouseMove(at + new Point(20, 10), RawInputModifiers.LeftMouseButton);
        host.Window.MouseUp(at + new Point(20, 10), MouseButton.Left);

        Assert.That(dragged, Has.Count.EqualTo(2));
    }

    [AvaloniaTest]
    public async Task What_is_dragged_is_ready_as_files_and_gone_when_the_window_closes()
    {
        List<string>? paths;
        using (WindowHost host = new WindowHost())
        {
            DiskPage page = OpenDisk(host, infected: false);
            paths = await host.Window.PrepareDragAsync(page, page.Items);
            Assert.That(paths, Has.Count.EqualTo(2), "the folder and the file; what is in the folder comes with it");
            Assert.That(File.ReadAllText(Path.Combine(paths![0], "List")), Is.EqualTo("fine"));
            Assert.That(File.ReadAllText(paths[1]), Is.EqualTo("fine"));
        }

        Assert.That(File.Exists(paths[1]), Is.False);
    }

    [AvaloniaTest]
    public async Task An_infected_file_is_not_dragged()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        host.Scan(host.WriteFloppyWithFiles("disk.adf", infected: true));
        DiskPage page = OpenDisk(host, null);

        Assert.That(await host.Window.PrepareDragAsync(page, page.Items), Is.Null);
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("virus"));
    }

    [AvaloniaTest]
    public void A_disk_without_files_says_why_and_opens_no_tab()
    {
        using WindowHost host = new WindowHost();
        host.Add(host.WriteSuspicious("game.adf"));

        host.Window.RunCommand("ui.disk.open");

        WindowHost.Until(() => host.Window.Frame.ErrorMessage != null, "the reason");
        Assert.That(host.Window.Frame.ErrorMessage, Does.StartWith("game.adf cannot be opened.").And.Contain("AmigaDOS"));
        Assert.That(host.Window.Tabs.Keys, Has.Count.EqualTo(1));
    }

    [AvaloniaTest]
    public void Closing_the_tab_lets_go_of_a_hard_disk_image()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteHardDisk("disk.hdf", infected: false);
        host.Add(path);
        host.Window.RunCommand("ui.disk.open");
        DiskPage page = Front(host);
        Assert.That(page.Rows[0].Item.IsFolder, Is.True);

        host.Window.Commands["ui.tab.close"].Invoke(["disk:" + path]);

        Assert.That(host.Window.CurrentDisk, Is.Null);
        File.Delete(path);
        Assert.That(File.Exists(path), Is.False);
    }

    // What scrolls can be reached by scrolling; the buttons above the list cannot.
    [AvaloniaTest]
    public void At_the_smallest_window_every_button_fits()
    {
        using WindowHost host = new WindowHost();
        host.Window.Width = host.Window.MinWidth;
        host.Window.Height = host.Window.MinHeight;
        DiskPage page = OpenDisk(host, infected: false);
        page.BeginCopy();
        Dispatcher.UIThread.RunJobs();

        Button[] buttons = [page.UpButton, page.StopButton, page.CopyButton, page.CopyAllButton];
        for (int i = 0; i < buttons.Length; i++)
        {
            Rect bounds = new Rect(buttons[i].Bounds.Size).TransformToAABB(buttons[i].TransformToVisual(host.Window)!.Value);
            Assert.That(bounds.Width, Is.GreaterThan(0), buttons[i].Name);
            Assert.That(new Rect(host.Window.ClientSize).Contains(bounds), Is.True, buttons[i].Name);
            Assert.That(buttons[i].Bounds.Width, Is.GreaterThanOrEqualTo(buttons[i].DesiredSize.Width - 1), buttons[i].Name + " is not squeezed");
        }

        page.EndCopy();
    }

    // For a collection of real disks: name its folder in AMIGAVIRUSSCAN_SAMPLES. Every tenth image is opened in a tab,
    // and all its folders and the first files of each are shown, for at most 45 seconds. The images are only read.
    [AvaloniaTest]
    public void Real_disks_can_be_gone_through()
    {
        string? folder = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_SAMPLES");
        if (string.IsNullOrEmpty(folder))
        {
            Assert.Ignore("Set AMIGAVIRUSSCAN_SAMPLES to a folder with disk images.");
        }

        using WindowHost host = new WindowHost();
        host.Add(folder!);
        long end = Environment.TickCount64 + 45_000;
        int opened = 0;
        int refused = 0;
        int folders = 0;
        int files = 0;
        int unreadable = 0;
        for (int i = 0; i < host.Window.Rows.Count && Environment.TickCount64 < end; i += 10)
        {
            string path = host.Window.Rows[i].Path;
            host.Window.Frame.ErrorMessage = null;
            host.Window.Commands["ui.disk.open"].Invoke([path]);
            WindowHost.Until(() => host.Window.CurrentDisk is { IsReading: false } || host.Window.Frame.ErrorMessage != null, "an answer for " + path);
            if (host.Window.CurrentDisk is not DiskPage page)
            {
                refused++;
                continue;
            }

            opened++;
            Stack<string> left = new Stack<string>();
            left.Push("/");
            while (left.Count > 0 && Environment.TickCount64 < end)
            {
                string next = left.Pop();
                Task show = page.ShowFolderAsync(next);
                WindowHost.Until(() => show.IsCompleted, next + " of " + path);
                Assert.That(show.Exception, Is.Null, next + " of " + path);
                folders++;
                int shown = 0;
                for (int f = 0; f < page.Rows.Count; f++)
                {
                    DiskFileRow row = page.Rows[f];
                    if (row.Item.WhyNot != null)
                    {
                        continue;
                    }

                    if (row.Item.IsFolder)
                    {
                        left.Push(row.Item.Path);
                    }
                    else if (row.Item.Size > 0 && shown++ < 3)
                    {
                        page.FileGrid.SelectedItem = row;
                        WindowHost.Until(() => page.ShownLines.Count > 0 || page.FileNote.Text!.Contains("cannot be read", StringComparison.Ordinal), row.Item.Path + " of " + path);
                        files++;
                        unreadable += page.ShownLines.Count == 0 ? 1 : 0;
                    }
                }
            }

            host.Window.Commands["ui.tab.close"].Invoke(["disk:" + path]);
        }

        TestContext.Out.WriteLine(opened + " opened, " + refused + " refused, " + folders + " folders, " + files + " files shown, " + unreadable + " not readable");
        Assert.That(opened, Is.GreaterThan(0));
    }

    private static DiskPage OpenDisk(WindowHost host, bool? infected)
    {
        if (infected is bool bad)
        {
            host.Add(host.WriteFloppyWithFiles("disk.adf", bad));
        }

        host.Window.RunCommand("ui.disk.open");
        return Front(host);
    }

    private static DiskPage Front(WindowHost host, string folder = "/")
    {
        WindowHost.Until(() => host.Window.CurrentDisk is DiskPage page && page.Rows.Count > 0 && page.Folder == folder && !page.IsReading, "the disk tab");
        return host.Window.CurrentDisk!;
    }

    private static void Answer(WindowHost host, string button)
    {
        DialogWindow question = host.Question();
        Assert.That(question.Press(button), Is.True, "the question has a button " + button);
        WindowHost.Until(() => !question.IsVisible, "the question to close");
    }

    private static List<string> Marked(DiskPage page)
    {
        List<string> marked = [];
        List<Visual> all = [.. page.FolderTree.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is Border { DataContext: DiskFolderNode node } bar && bar.Classes.Contains("open-tile") && bar.IsVisible)
            {
                marked.Add(node.Path);
            }
        }

        return marked;
    }

    private static bool HasArrow(DiskPage page, string path)
    {
        List<Visual> all = [.. page.FolderTree.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is Avalonia.Controls.Primitives.ToggleButton arrow && arrow.DataContext is DiskFolderNode node && node.Path == path)
            {
                return arrow.IsEffectivelyVisible;
            }
        }

        throw new AssertionException("No line for " + path + " in the tree");
    }

    internal static Point CentreOf(WindowHost host, DiskPage page, string name)
    {
        page.UpdateLayout();
        List<Visual> all = [.. page.FileGrid.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is DataGridRow { DataContext: DiskFileRow row } line && row.Name == name)
            {
                return line.TranslatePoint(new Point(60, line.Bounds.Height / 2), host.Window)!.Value;
            }
        }

        throw new AssertionException("No line " + name);
    }

    private static List<string> Names(DiskPage page)
    {
        List<string> names = [];
        for (int i = 0; i < page.Rows.Count; i++)
        {
            names.Add(page.Rows[i].Name);
        }

        return names;
    }
}
