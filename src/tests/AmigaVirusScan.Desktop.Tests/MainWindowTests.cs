//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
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

namespace AmigaVirusScan.Desktop.Tests;

[TestFixture]
public sealed class MainWindowTests
{
    [AvaloniaTest]
    public void A_folder_is_scanned_and_each_disk_gets_its_verdict()
    {
        using WindowHost host = new WindowHost();
        host.WriteClean("clean.adf");
        host.WriteSuspicious("bad.adf");
        host.WriteDisk("game.adf", WindowHost.LoaderBlock());
        File.WriteAllBytes(Path.Combine(host.Folder, "tiny.adf"), new byte[100]);
        File.WriteAllText(Path.Combine(host.Folder, "readme.txt"), "not a disk");

        host.Scan(host.Folder);

        Assert.That(host.Window.Rows, Has.Count.EqualTo(4), "the text file is not a disk image");
        Assert.That(Verdict(host, "clean.adf"), Is.EqualTo("CLEAN"));
        Assert.That(Verdict(host, "bad.adf"), Is.EqualTo("SUSPICIOUS"));
        Assert.That(Verdict(host, "game.adf"), Is.EqualTo("UNKNOWN"));
        Assert.That(Verdict(host, "tiny.adf"), Is.EqualTo("UNREADABLE"), "one bad file is listed and does not stop the rest");
        Assert.That(host.Window.Frame.StatusText, Does.Contain("Scanned 4 disk images").And.Contain("1 boot block needs repair"));
    }

    [AvaloniaTest]
    public void Adding_a_folder_only_lists_the_disks_until_a_scan_is_asked_for()
    {
        using WindowHost host = new WindowHost();
        host.WriteClean("clean.adf");
        string bad = host.WriteSuspicious("bad.adf");

        host.Add(host.Folder);

        Assert.That(host.Window.Rows, Has.Count.EqualTo(2));
        Assert.That(Verdict(host, "clean.adf"), Is.EqualTo("NOT SCANNED"));
        Assert.That(Verdict(host, "bad.adf"), Is.EqualTo("NOT SCANNED"));
        Assert.That(host.Window.SubjectName.Text, Is.EqualTo("2 disk images, not scanned"));
        Assert.That(host.Window.Frame.StatusText, Is.EqualTo("Added 2 disk images. Press Scan to check them."));

        host.Window.RunCommand("ui.scan.start");
        WindowHost.Until(() => !host.Window.IsBusy, "the scan to end");

        Assert.That(Verdict(host, "clean.adf"), Is.EqualTo("CLEAN"));
        Assert.That(Verdict(host, "bad.adf"), Is.EqualTo("SUSPICIOUS"));

        // Adding a scanned disk once more keeps its verdict, and a new one waits for its own scan.
        host.Add(bad, host.WriteClean("new.adf"));
        Assert.That(Verdict(host, "bad.adf"), Is.EqualTo("SUSPICIOUS"));
        Assert.That(Verdict(host, "new.adf"), Is.EqualTo("NOT SCANNED"));
        Assert.That(host.Window.SubjectName.Text, Is.EqualTo("3 disk images, 1 needs repair, 1 not scanned"));
    }

    [AvaloniaTest]
    public void Files_named_on_the_command_line_are_not_scanned_either()
    {
        using WindowHost host = new WindowHost();
        host.Window.AddFromCommandLine([host.WriteClean("a.adf")]);
        WindowHost.Until(() => !host.Window.IsBusy, "the file to be added");

        Assert.That(Verdict(host, "a.adf"), Is.EqualTo("NOT SCANNED"));
    }

    [AvaloniaTest]
    public void A_disk_that_is_not_scanned_cannot_be_repaired()
    {
        using WindowHost host = new WindowHost();
        host.Add(host.WriteSuspicious("bad.adf"));

        host.Window.RunCommand("ui.repair.start");

        Assert.That(Dialogs.Open, Is.Empty);
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("not scanned yet"));

        host.Window.RunCommand("ui.repair.all");
        Assert.That(Dialogs.Open, Is.Empty);
        Assert.That(host.Window.Frame.StatusText, Does.Contain("1 disk is not scanned"));
    }

    [AvaloniaTest]
    public void The_same_file_added_twice_is_one_line()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteClean("a.adf");

        host.Scan(path);
        host.Scan(path);

        Assert.That(host.Window.Rows, Has.Count.EqualTo(1));
    }

    [AvaloniaTest]
    public void The_detail_pane_shows_the_selected_disk()
    {
        using WindowHost host = new WindowHost();
        host.WriteClean("a.adf");
        host.WriteSuspicious("b.adf");
        host.Scan(host.Folder);

        host.Window.Commands["ui.disk.select"].Invoke(["b.adf"]);
        Dispatcher.UIThread.RunJobs();

        SelectableTextBlock detail = host.Window.FindDescendantOfType<SelectableTextBlock>(false, t => t.Name == "DetailText")!;
        Assert.That(detail.Text, Does.StartWith("SUSPICIOUS"));
        Assert.That(detail.Text, Does.Contain("sets CoolCapture"));
        Assert.That(detail.Text, Does.Contain("0000  44 4F 53 00"), "the hex dump");
    }

    [AvaloniaTest]
    public void The_side_panel_group_filters_the_list()
    {
        using WindowHost host = new WindowHost();
        host.WriteClean("a.adf");
        host.WriteSuspicious("b.adf");
        host.Scan(host.Folder);

        host.Window.RunCommand("ui.filter.set", "Suspicious");
        Assert.That(host.Window.ShownRows, Has.Count.EqualTo(1));
        Assert.That(host.Window.ShownRows[0].FileName, Is.EqualTo("b.adf"));

        host.Window.RunCommand("ui.filter.set", "All");
        Assert.That(host.Window.ShownRows, Has.Count.EqualTo(2));
    }

    [AvaloniaTest]
    public void The_side_panel_shows_how_many_disks_each_group_has()
    {
        using WindowHost host = new WindowHost();
        host.WriteClean("a.adf");
        host.WriteClean("b.adf");
        host.WriteSuspicious("c.adf");
        host.Scan(host.Folder);

        List<string> texts = new List<string>();
        using IEnumerator<Visual> e = host.Window.GetVisualDescendants().GetEnumerator();
        while (e.MoveNext())
        {
            if (e.Current is SideNavItem item)
            {
                texts.Add(item.Text);
            }
        }

        Assert.That(texts, Does.Contain("All disks (3)"));
        Assert.That(texts, Does.Contain("Clean (2)"));
        Assert.That(texts, Does.Contain("Suspicious (1)"));
        Assert.That(texts, Does.Contain("Viruses"), "an empty group shows no count");
    }

    [AvaloniaTest]
    public void Repairing_a_clean_disk_says_there_is_nothing_to_repair()
    {
        using WindowHost host = new WindowHost();
        host.Scan(host.WriteClean("a.adf"));

        host.Window.RunCommand("ui.repair.start");

        Assert.That(host.Question().Text, Does.StartWith("This disk is clean"));
        host.Answer("Cancel");
    }

    [AvaloniaTest]
    public void Repair_changes_nothing_when_the_question_is_cancelled()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteSuspicious("bad.adf");
        byte[] before = File.ReadAllBytes(path);
        host.Scan(path);

        host.Window.RunCommand("ui.repair.start");
        host.Answer("Cancel");

        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before));
        Assert.That(Directory.GetFiles(host.Folder), Has.Length.EqualTo(1), "and no backup is written");
    }

    [AvaloniaTest]
    public void Repair_installs_the_standard_boot_block_keeps_a_backup_and_scans_again()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteSuspicious("bad.adf");
        host.Scan(path);

        host.Window.RunCommand("ui.repair.start");
        host.Answer(MainWindow.InstallWord);

        Assert.That(host.Window.Frame.ErrorMessage ?? string.Empty, Is.Empty);
        Assert.That(Verdict(host, "bad.adf"), Is.EqualTo("CLEAN"));
        Assert.That(StandardBootBlocks.Identify(File.ReadAllBytes(path).AsSpan(0, BootBlock.Size)), Is.EqualTo(StandardBootKind.Kickstart1x));
        Assert.That(File.ReadAllBytes(path + BootBlockRepairer.BackupSuffix), Is.EqualTo(WindowHost.SuspiciousBlock()));
        Assert.That(MainWindow.Log.Read()[0], Does.Contain(path).And.Contain("Boot block replaced. It was: ").And.Contain(path + BootBlockRepairer.BackupSuffix));
    }

    [AvaloniaTest]
    public void Repair_can_remove_the_boot_code_instead()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteSuspicious("bad.adf");
        host.Scan(path);

        host.Window.RunCommand("ui.repair.start");
        host.Answer(MainWindow.ClearWord);

        Assert.That(Verdict(host, "bad.adf"), Is.EqualTo("NOT BOOTABLE"));
        Assert.That(BootBlock.IsCodeEmpty(File.ReadAllBytes(path).AsSpan(0, BootBlock.Size)), Is.True);
    }

    [AvaloniaTest]
    public void Repairing_a_disk_that_is_not_infected_warns_first()
    {
        using WindowHost host = new WindowHost();
        host.Scan(host.WriteDisk("game.adf", WindowHost.LoaderBlock()));

        host.Window.RunCommand("ui.repair.start");

        Assert.That(host.Question().Text, Does.Contain("NOT known as a virus"));
        host.Answer("Cancel");
    }

    [AvaloniaTest]
    public void Repair_all_touches_only_the_infected_disks()
    {
        using WindowHost host = new WindowHost();
        host.WriteSuspicious("bad1.adf");
        host.WriteSuspicious("bad2.adf");
        string game = host.WriteDisk("game.adf", WindowHost.LoaderBlock());
        byte[] gameBefore = File.ReadAllBytes(game);
        host.Scan(host.Folder);

        host.Window.RunCommand("ui.repair.all");
        Assert.That(host.Question().Heading, Is.EqualTo("Repair 2 disks?"));
        host.Answer(MainWindow.RepairWord);

        Assert.That(Verdict(host, "bad1.adf"), Is.EqualTo("CLEAN"));
        Assert.That(Verdict(host, "bad2.adf"), Is.EqualTo("CLEAN"));
        Assert.That(File.ReadAllBytes(game), Is.EqualTo(gameBefore), "a game's own loader is left alone");
    }

    [AvaloniaTest]
    public void Repair_takes_the_viruses_out_of_the_files_and_keeps_the_old_image()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithFiles("bad.adf", infected: true);
        byte[] before = File.ReadAllBytes(path);
        host.Scan(path);

        host.Window.RunCommand("ui.repair.start");
        Assert.That(host.Question().Items(), Does.Contain("Repair: /C/Dir (Example Virus)").And.Contain("Repair: /C/Copy (Example Virus)"));
        host.Answer(MainWindow.RepairWord);

        Assert.That(host.Window.Frame.ErrorMessage ?? string.Empty, Is.Empty);
        Assert.That(host.Window.Rows[0].HasInfectedFiles, Is.False);
        Assert.That(host.Window.Frame.StatusText, Does.Contain("Virus taken out of 2 files").And.Contain("bad.adf.before-repair.bak"));
        Assert.That(File.ReadAllBytes(path + FileRepairer.BackupSuffix), Is.EqualTo(before));
        Assert.That(MainWindow.Log.Read()[0], Does.Contain(path).And.Contain("/C/Dir: Example Virus taken out.").And.Contain(path + FileRepairer.BackupSuffix));
    }

    [AvaloniaTest]
    public void The_questions_name_every_file_however_many_there_are()
    {
        const int Many = 40;
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string[] names = new string[Many];
        string[] repairs = new string[Many];
        for (int i = 0; i < Many; i++)
        {
            names[i] = "File" + (i + 10);
            repairs[i] = "Repair: /" + names[i] + " (Example Virus)";
        }

        string path = host.WriteFloppyWithContent("bad.adf", "BAD", names);
        host.Scan(path);

        host.Window.RunCommand("ui.repair.start");
        Assert.That(host.Question().Items(), Is.EquivalentTo(repairs));
        Assert.That(host.Question().Bounds.Height, Is.LessThan(600), "the buttons stay on a small screen");
        host.Question().Press("Cancel");
        Dispatcher.UIThread.RunJobs();

        host.Window.RunCommand("ui.disk.open", "bad.adf");
        WindowHost.Until(() => host.Window.CurrentDisk is DiskPage { IsReading: false } open && open.Rows.Count > 0, "the files of the disk");
        DiskPage page = host.Window.CurrentDisk!;
        page.FileGrid.SelectAll();
        Dispatcher.UIThread.RunJobs();
        Assert.That(page.SelectedItems(), Has.Count.EqualTo(Many));
        host.Window.RunCommand("ui.browse.delete");
        List<string> lines = host.Question().Items();
        Assert.That(lines, Has.Count.EqualTo(Many));
        Assert.That(lines[Many - 1], Does.Contain(names[Many - 1]));
        host.Question().Press("Cancel");
        Dispatcher.UIThread.RunJobs();
    }

    [AvaloniaTest]
    public void A_file_that_is_a_virus_is_deleted_only_with_the_button_that_says_so()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteFloppyWithFiles("bad.adf", infected: true, virusFile: true);
        host.Scan(path);

        host.Window.RunCommand("ui.repair.start");
        Assert.That(host.Question().Items()[0], Is.EqualTo("Delete: /Virus (Example)"), "deleting is named first");
        host.Answer(MainWindow.KeepWord);
        Assert.That(host.Window.Rows[0].InfectedFiles, Has.Count.EqualTo(1));

        host.Window.RunCommand("ui.repair.start");
        host.Answer(MainWindow.DeleteWord);
        Assert.That(host.Window.Rows[0].HasInfectedFiles, Is.False);
        Assert.That(host.Window.Frame.StatusText, Does.Contain("1 virus file deleted"));
        Assert.That(MainWindow.Log.Read()[0], Does.Contain("/Virus: the whole file is Example, deleted."));
    }

    [AvaloniaTest]
    public void Repair_all_repairs_floppies_and_hard_disks()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        host.Scan(host.WriteFloppyWithFiles("bad.adf", infected: true), host.WriteHardDisk("bad.hdf", infected: true), host.WriteSuspicious("boot.adf"));

        host.Window.RunCommand("ui.repair.all");
        host.Answer(MainWindow.RepairWord);

        for (int i = 0; i < 3; i++)
        {
            Assert.That(host.Window.Rows[i].NeedsRepair, Is.False, host.Window.Rows[i].FileName);
        }
    }

    // The tab holds a hard disk image open, and shows the files as they were.
    [AvaloniaTest]
    public void An_open_disk_tab_shows_the_repaired_files()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string path = host.WriteHardDisk("bad.hdf", infected: true);
        host.Scan(path);
        host.Window.RunCommand("ui.disk.open");
        WindowHost.Until(() => host.Window.CurrentDisk != null, "the disk tab");
        DiskPage old = host.Window.CurrentDisk!;

        host.Window.RunCommand("ui.repair.start");
        host.Answer(MainWindow.RepairWord);

        Assert.That(host.Window.Frame.ErrorMessage ?? string.Empty, Is.Empty);
        Assert.That(host.Window.Rows[0].HasInfectedFiles, Is.False);
        WindowHost.Until(() => host.Window.CurrentDisk != null && host.Window.CurrentDisk != old, "the tab to open again");
    }

    [AvaloniaTest]
    public void The_backup_can_be_written_back()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteDisk("game.adf", WindowHost.LoaderBlock());
        byte[] before = File.ReadAllBytes(path);
        host.Scan(path);
        host.Window.RunCommand("ui.repair.start");
        host.Answer(MainWindow.InstallWord);
        Assert.That(File.ReadAllBytes(path), Is.Not.EqualTo(before));

        host.Window.RunCommand("ui.bootblock.write", path + BootBlockRepairer.BackupSuffix);
        host.Answer("Write boot block");

        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before));
    }

    [AvaloniaTest]
    public void Saving_a_boot_block_by_name_never_overwrites_a_file()
    {
        using WindowHost host = new WindowHost();
        host.Scan(host.WriteSuspicious("bad.adf"));
        string output = Path.Combine(host.Folder, "boot.bin");

        host.Window.RunCommand("ui.bootblock.save", output);
        Assert.That(File.ReadAllBytes(output), Is.EqualTo(WindowHost.SuspiciousBlock()));

        host.Window.RunCommand("ui.bootblock.save", output);
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("boot.bin"));
    }

    [AvaloniaTest]
    public void Removing_a_disk_from_the_list_leaves_the_file()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteClean("a.adf");
        host.Scan(path);

        host.Window.KeyPressQwerty(PhysicalKey.Delete, RawInputModifiers.None);
        Dispatcher.UIThread.RunJobs();

        Assert.That(host.Window.Rows, Is.Empty);
        Assert.That(File.Exists(path), Is.True);
    }

    [AvaloniaTest]
    public void An_error_stays_in_the_strip_until_it_is_dismissed()
    {
        using WindowHost host = new WindowHost();

        host.Window.RunCommand("ui.repair.start");
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("Select a disk"));

        host.Window.RunCommand("ui.error.dismiss");
        Assert.That(host.Window.Frame.ErrorMessage ?? string.Empty, Is.Empty);
    }

    [AvaloniaTest]
    public void Settings_apply_on_save_and_not_on_cancel()
    {
        using WindowHost host = new WindowHost();
        Assert.That(UiSettings.Instance.KeepBackup, Is.True);

        host.Window.RunCommand("ui.settings.open");
        host.Window.Commands["ui.settings.set"].Invoke(["backup", "off"]);
        host.Window.RunCommand("ui.settings.cancel");
        Assert.That(UiSettings.Instance.KeepBackup, Is.True);
        Assert.That(host.Window.OpenSettingsPage, Is.Null, "the tab is closed");

        host.Window.RunCommand("ui.settings.open");
        host.Window.Commands["ui.settings.set"].Invoke(["backup", "off"]);
        host.Window.RunCommand("ui.settings.save");
        try
        {
            Assert.That(UiSettings.Instance.KeepBackup, Is.False);
            UiSettings.Forget();
            Assert.That(UiSettings.Instance.KeepBackup, Is.False, "it is in the file too");
        }
        finally
        {
            UiSettings.Instance.KeepBackup = true;
            UiSettings.Instance.Write();
        }
    }

    [AvaloniaTest]
    public void Infected_files_make_the_disk_a_virus_and_are_named()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        string bad = host.WriteFloppyWithFiles("bad.adf", infected: true);
        string hard = host.WriteHardDisk("good.hdf", infected: false);

        host.Scan(bad, hard);

        DiskRow row = host.Window.Rows[0];
        Assert.That(row.VerdictWord, Is.EqualTo("VIRUS"));
        Assert.That(row.Group, Is.EqualTo(DiskFilter.Virus));
        Assert.That(row.IsFault, Is.True);
        Assert.That(row.FilesText, Is.EqualTo("4, 2 infected"));
        Assert.That(row.Report(), Does.Contain("/C/Dir").And.Contain("/C/Copy").And.Contain("Example Virus"));
        Assert.That(row.NeedsBootRepair, Is.False, "the boot block is fine");
        Assert.That(row.NeedsRepair, Is.True, "but its files are not");
        Assert.That(host.Window.Rows[1].VerdictWord, Is.EqualTo("NO VIRUS"));
        Assert.That(host.Window.Rows[1].IsGood, Is.True);
        Assert.That(host.Window.Frame.StatusText, Does.Contain("1 with infected files"));
        Assert.That(host.Window.Frame.SidePanelSummary, Does.Contain("1 disk has infected files"));
        Assert.That(host.Window.RunForMcp("ui_state", null), Does.Contain("Example Virus"));
    }

    [AvaloniaTest]
    public void A_hard_disk_is_without_the_library_not_called_clean_and_has_nothing_to_repair()
    {
        using WindowHost host = new WindowHost();
        string hard = host.WriteHardDisk("disk.hdf", infected: true);
        host.Scan(hard);

        Assert.That(host.Window.Rows[0].VerdictWord, Is.EqualTo("NOT CHECKED"));
        Assert.That(host.Window.Rows[0].IsWarning, Is.True);
        Assert.That(host.Window.Frame.StatusText, Does.Contain("Only boot blocks were checked"));

        host.Window.RunCommand("ui.repair.start");
        WindowHost.Until(() => !string.IsNullOrEmpty(host.Window.Frame.ErrorMessage), "the error");
        Assert.That(host.Window.Frame.ErrorMessage, Does.Contain("hard disk"));
    }

    [AvaloniaTest]
    public void Checking_files_can_be_switched_off()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        UiSettings.Instance.CheckFiles = false;
        try
        {
            host.Scan(host.WriteFloppyWithFiles("bad.adf", infected: true));
            Assert.That(host.Window.Rows[0].HasInfectedFiles, Is.False);
            Assert.That(host.Window.Rows[0].Report(), Does.Contain("switched off"));
        }
        finally
        {
            UiSettings.Instance.CheckFiles = true;
        }
    }

    [AvaloniaTest]
    public void The_library_is_offered_once_and_nothing_is_downloaded_without_a_yes()
    {
        using WindowHost host = new WindowHost();
        UiSettings.Instance.AskedForLibrary = false;
        try
        {
            host.Window.OfferLibrary();
            Assert.That(host.Question().Heading, Does.Contain("Amiga virus library"));
            host.Answer("Not now");

            Assert.That(XvsPackage.IsIn(AppFiles.LibraryFolder), Is.False);
            Assert.That(UiSettings.Instance.AskedForLibrary, Is.True);
            host.Window.OfferLibrary();
            Assert.That(Dialogs.Open, Is.Empty, "not asked twice");
        }
        finally
        {
            // The program the tests start has opened no window of its own, so this is as it was.
            UiSettings.Instance.AskedForLibrary = true;
        }
    }

    [AvaloniaTest]
    public void About_is_a_section_of_settings_and_credits_the_database()
    {
        using WindowHost host = new WindowHost();

        host.Window.RunCommand("ui.about.open");

        Assert.That(host.Window.OpenSettingsPage!.Tab.SelectedSection, Is.EqualTo("About"));
        Assert.That(host.Window.OpenSettingsPage.Tab.AboutPage!.IsEffectivelyVisible, Is.True);
        AboutLine[] credits = [.. AboutProgram.Groups()[0].Lines];
        Assert.That(credits[0].Text, Does.Contain("Jason and Jordan Smith"));
        Assert.That(credits[1].Text, Does.Contain("Georg Wittmann, Alex van Niel and Jan Erik Olausen"));
    }

    // At the smallest window size no button may be cut off. What scrolls is left out: it can be
    // reached by scrolling.
    [AvaloniaTest]
    public void At_its_minimum_size_no_button_is_cut_off()
    {
        using WindowHost host = new WindowHost();
        MainWindow window = host.Window;
        window.Width = window.MinWidth;
        window.Height = window.MinHeight;
        Dispatcher.UIThread.RunJobs();

        int seen = 0;
        List<string> cut = new List<string>();
        using IEnumerator<Visual> e = window.GetVisualDescendants().GetEnumerator();
        while (e.MoveNext())
        {
            if (e.Current is not Button { IsEffectivelyVisible: true } button || button.FindAncestorOfType<ScrollViewer>() != null)
            {
                continue;
            }

            seen++;
            Point? at = button.TranslatePoint(new Point(0, 0), window);
            bool narrow = button.Bounds.Width + 0.5 < button.DesiredSize.Width - button.Margin.Left - button.Margin.Right;
            if (at == null || narrow || at.Value.X < 0 || at.Value.Y < 0
                || at.Value.X + button.Bounds.Width > window.ClientSize.Width + 0.5
                || at.Value.Y + button.Bounds.Height > window.ClientSize.Height + 0.5)
            {
                cut.Add(button.Name + "/" + button.Content + " at " + at + " size " + button.Bounds.Size);
            }
        }

        // Every column of the list must stay readable too.
        DataGrid grid = window.FindDescendantOfType<DataGrid>()!;
        for (int i = 0; i < grid.Columns.Count; i++)
        {
            Assert.That(grid.Columns[i].ActualWidth, Is.GreaterThanOrEqualTo(70), "column " + grid.Columns[i].Header);
        }

        Assert.That(cut, Is.Empty);
        Assert.That(seen, Is.GreaterThan(5), "the check must have seen the tool buttons");
    }

    private static string Verdict(WindowHost host, string fileName)
    {
        for (int i = 0; i < host.Window.Rows.Count; i++)
        {
            if (host.Window.Rows[i].FileName == fileName)
            {
                return host.Window.Rows[i].VerdictWord;
            }
        }

        return "not in the list";
    }
}
