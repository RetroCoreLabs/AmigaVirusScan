//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.NUnit;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.TextFormatting;
using Avalonia.Threading;
using Avalonia.VisualTree;
using NUnit.Framework;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// Every list with columns: each column can be made wider and narrower with the mouse, and a click on each heading sorts.
/// </summary>
[TestFixture]
public sealed class GridTests
{
    [AvaloniaTest]
    public void Every_column_of_the_disk_list_can_be_resized([Values(1200, 1900)] int width)
    {
        using WindowHost host = new WindowHost();
        host.Window.Width = width;
        AddDisks(host);
        CheckResize(host, host.Window.DiskGrid);
    }

    [AvaloniaTest]
    public void Every_column_of_the_file_list_can_be_resized([Values(1200, 1900)] int width)
    {
        using WindowHost host = new WindowHost();
        host.Window.Width = width;
        CheckResize(host, OpenDisk(host).FileGrid);
    }

    [AvaloniaTest]
    public void Every_heading_of_the_disk_list_sorts_both_ways()
    {
        using WindowHost host = new WindowHost();
        AddDisks(host);
        CheckSort(host, host.Window.DiskGrid);
    }

    [AvaloniaTest]
    public void Every_heading_of_the_file_list_sorts_both_ways()
    {
        using WindowHost host = new WindowHost();
        CheckSort(host, OpenDisk(host).FileGrid);
    }

    [AvaloniaTest]
    public void The_order_of_the_file_list_stays_in_the_next_folder_and_keeps_folders_together()
    {
        using WindowHost host = new WindowHost();
        DiskPage page = OpenDisk(host);
        Click(host, page.FileGrid, "Size");
        Click(host, page.FileGrid, "Size");
        Task show = page.ShowFolderAsync("/Sub");
        WindowHost.Until(() => show.IsCompleted, "the folder");
        Assert.That(Shown(host, page.FileGrid), Is.EqualTo(new[] { "f", "e", "Inner" }), "the files are equally large, so their names decide; the order is turned, so the folders are last, as in Windows Explorer");
        Click(host, page.FileGrid, "Size");
        Assert.That(Shown(host, page.FileGrid), Is.EqualTo(new[] { "Inner", "e", "f" }));
    }

    // Numbers are sorted as numbers: 9 comes before 10.
    [AvaloniaTest]
    public void The_files_column_is_sorted_as_a_number()
    {
        using WindowHost host = new WindowHost();
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        List<string> ten = [];
        for (int i = 0; i < 10; i++)
        {
            ten.Add("F" + i);
        }

        host.Scan(host.WriteFloppyWithNames("ten.adf", [.. ten]), host.WriteFloppyWithNames("nine.adf", [.. ten.GetRange(0, 9)]));
        Click(host, host.Window.DiskGrid, "Files");
        Assert.That(Shown(host, host.Window.DiskGrid), Is.EqualTo(new[] { "nine.adf", "ten.adf" }));
    }

    // The parts of a hex line have different colours; together they are still the whole line.
    [AvaloniaTest]
    public void A_hex_line_is_shown_whole()
    {
        using WindowHost host = new WindowHost();
        DiskPage page = OpenDisk(host);
        host.Window.Commands["ui.browse.select"].Invoke(["/a"]);
        WindowHost.Until(() => page.ShownLines.Count > 0, "the file");
        host.Window.RunCommand("ui.browse.view", "hex");
        Dispatcher.UIThread.RunJobs();
        page.Lines.UpdateLayout();
        List<Visual> all = [.. page.Lines.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is TextBlock { Inlines.Count: 3 } line)
            {
                Assert.That(line.Inlines!.Text, Is.EqualTo(page.ShownLines[0]));
                return;
            }
        }

        Assert.Fail("No line in three colours");
    }

    // The hex dump and the report have columns: a narrow letter must be as wide as a broad one, on every system.
    [AvaloniaTest]
    public void The_report_is_in_a_font_with_equal_letters()
    {
        using WindowHost host = new WindowHost();
        SelectableTextBlock report = host.Window.DetailText;
        Typeface font = new Typeface(report.FontFamily);
        double narrow = new TextLayout("iiiiiiiiii", font, 13, Brushes.Black).WidthIncludingTrailingWhitespace;
        double broad = new TextLayout("WWWWWWWWWW", font, 13, Brushes.Black).WidthIncludingTrailingWhitespace;
        Assert.That(narrow, Is.GreaterThan(0).And.EqualTo(broad).Within(0.01), report.FontFamily.ToString());
    }

    private static void AddDisks(WindowHost host)
    {
        host.Window.LibraryForTests = new WindowHost.WordLibrary();
        host.Scan(host.WriteFloppyWithFiles("b.adf", infected: true), host.WriteFloppyWithNames("a.adf", "One"), host.WriteSuspicious("c.adf"), host.WriteHardDisk("d.hdf", infected: false));
    }

    private static DiskPage OpenDisk(WindowHost host)
    {
        host.Add(host.WriteFloppyWithNames("disk.adf", "b", "a", "c", "Sub/f", "Sub/e", "Sub/Inner/x"));
        host.Window.RunCommand("ui.disk.open");
        WindowHost.Until(() => host.Window.CurrentDisk is { IsReading: false } page && page.Rows.Count > 0, "the disk tab");
        return host.Window.CurrentDisk!;
    }

    // Drags the right edge of each heading 40 to the right and then 60 to the left, as a user does.
    private static void CheckResize(WindowHost host, DataGrid grid)
    {
        List<string> stuck = [];
        for (int i = 0; i < grid.Columns.Count; i++)
        {
            DataGridColumn column = grid.Columns[i];
            Settle(grid, column);
            double before = column.ActualWidth;
            Drag(host, Heading(grid, column), 40);
            double wide = column.ActualWidth;
            if (Math.Abs(wide - before - 40) > 2)
            {
                stuck.Add(column.Header + " wider: " + before.ToString("0", CultureInfo.InvariantCulture) + " to " + wide.ToString("0", CultureInfo.InvariantCulture));
            }

            Settle(grid, column);
            Drag(host, Heading(grid, column), -60);
            if (Math.Abs(wide - column.ActualWidth - 60) > 2)
            {
                stuck.Add(column.Header + " narrower: " + wide.ToString("0", CultureInfo.InvariantCulture) + " to " + column.ActualWidth.ToString("0", CultureInfo.InvariantCulture));
            }
        }

        Assert.That(stuck, Is.Empty);
    }

    private static void CheckSort(WindowHost host, DataGrid grid)
    {
        for (int i = 0; i < grid.Columns.Count; i++)
        {
            string name = (string)grid.Columns[i].Header!;
            Click(host, grid, name);
            Assert.That(Classes(grid, i), Does.Contain(":sortascending"), name);
            Click(host, grid, name);
            Assert.That(Classes(grid, i), Does.Contain(":sortdescending"), name);
        }

        string first = grid == host.Window.DiskGrid ? "File" : "Name";
        Click(host, grid, first);
        List<string> up = Shown(host, grid);
        Click(host, grid, first);
        List<string> down = Shown(host, grid);
        down.Reverse();
        Assert.That(up, Is.EqualTo(down));
        Assert.That(up, Has.Count.GreaterThan(2));
    }

    private static Classes Classes(DataGrid grid, int column) => Heading(grid, grid.Columns[column]).Classes;

    private static void Click(WindowHost host, DataGrid grid, string heading)
    {
        for (int i = 0; i < grid.Columns.Count; i++)
        {
            if ((string)grid.Columns[i].Header! == heading)
            {
                Settle(grid, grid.Columns[i]);
                DataGridColumnHeader header = Heading(grid, grid.Columns[i]);
                Point at = header.TranslatePoint(new Point(20, header.Bounds.Height / 2), host.Window)!.Value;
                host.Window.MouseDown(at, MouseButton.Left);
                host.Window.MouseUp(at, MouseButton.Left);
                Settle(grid, grid.Columns[i]);
                return;
            }
        }

        throw new AssertionException("No column " + heading);
    }

    private static void Drag(WindowHost host, DataGridColumnHeader header, double way)
    {
        Point from = header.TranslatePoint(new Point(header.Bounds.Width - 2, header.Bounds.Height / 2), host.Window)!.Value;
        host.Window.MouseMove(from);
        host.Window.MouseDown(from, MouseButton.Left);
        host.Window.MouseMove(from + new Point(way / 2, 0), RawInputModifiers.LeftMouseButton);
        host.Window.MouseMove(from + new Point(way, 0), RawInputModifiers.LeftMouseButton);
        host.Window.MouseUp(from + new Point(way, 0), MouseButton.Left);
        Dispatcher.UIThread.RunJobs();
        header.UpdateLayout();
    }

    private static void Settle(DataGrid grid, DataGridColumn column)
    {
        Dispatcher.UIThread.RunJobs();
        grid.ScrollIntoView(null, column);
        grid.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
    }

    private static DataGridColumnHeader Heading(DataGrid grid, DataGridColumn column)
    {
        List<Visual> all = [.. grid.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is DataGridColumnHeader header && Equals(header.Content, column.Header))
            {
                return header;
            }
        }

        throw new AssertionException("No heading for " + column.Header);
    }

    // The names in the rows, from top to bottom on screen.
    private static List<string> Shown(WindowHost host, DataGrid grid)
    {
        grid.UpdateLayout();
        SortedDictionary<double, string> rows = [];
        List<Visual> all = [.. grid.GetVisualDescendants()];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i] is DataGridRow { IsVisible: true } line)
            {
                string? name = line.DataContext is DiskFileRow file ? file.Name : (line.DataContext as DiskRow)?.FileName;
                if (name != null)
                {
                    rows[line.TranslatePoint(default, host.Window)!.Value.Y] = name;
                }
            }
        }

        return [.. rows.Values];
    }
}
