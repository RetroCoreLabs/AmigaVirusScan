//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using RetroFrame.Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

// The Directory tree in the side panel: the disks in the list by the address they were added from, with the files on
// them. The list and the tree show one selection: a disk or file picked in the tree selects its disk in the list, and the
// other way round. A folder picked in the tree leaves the list without a selected disk.
public partial class MainWindow
{
    // The room the tree keeps when the window is low; the rows above it scroll then.
    private const double SmallestTree = 200;

    // The folders that were added, and the folders of files that were added one by one. They become the top lines.
    private readonly List<string> _added = new();

    // The top lines on screen. The tree is built again when the list changes; which lines are open is read from the old one.
    private List<DirectoryNode> _tree = new();

    /// <summary>
    /// Gets the top lines of the Directory tree.
    /// </summary>
    internal IReadOnlyList<DirectoryNode> DirectoryTop => _tree;

    /// <summary>
    /// Gets the selected line of the Directory tree, or null.
    /// </summary>
    internal DirectoryNode? SelectedNode => DirectoryTree.SelectedItem as DirectoryNode;

    private void SetUpDirectory()
    {
        DirectoryTree.SelectionChanged += OnNodeSelected;
        SideParts.SizeChanged += (_, _) => LayOutSide();
        Frame.PropertyChanged += (_, e) =>
        {
            if (e.Property == AppFrame.SidePanelStateProperty)
            {
                LayOutSide();
            }
        };

        AddCommand("ui.directory.show", "Opens the side panel, where the Directory tree is: the folders the disks were added from, the disks, and the files on them.", ShowDirectory);
        AddCommand(
            "ui.directory.select",
            "Selects a line of the Directory tree by its address: a folder, a disk image, or the path of a disk image followed by the path on the Amiga disk, for example D:\\Amiga\\Games.adf/C/Dir. ui_directory_list gives the addresses.",
            ["address"],
            v =>
            {
                ShowDirectory();
                SelectNode(NodeAt(v[0]!));
                return null;
            });
        AddCommand(
            "ui.directory.expand",
            "Opens or closes a line of the Directory tree: open or closed.",
            ["address", "state"],
            v =>
            {
                bool open = v[1]!.ToUpperInvariant() switch
                {
                    "OPEN" => true,
                    "CLOSED" => false,
                    _ => throw new ArgumentException("The state is open or closed."),
                };
                ShowDirectory();
                NodeAt(v[0]!).IsExpanded = open;
                return null;
            });
        AddCommand(
            "ui.directory.list",
            "Lists the lines right below one line of the Directory tree, each with its address and what was found. Without an address it lists the top lines.",
            ["address?"],
            v => ListNodes(string.IsNullOrWhiteSpace(v[0]) ? null : v[0]));
        AddCommand("ui.directory.scan", "Scans the disks at and below the selected line of the Directory tree, also those already scanned.", ScanNode, whenIdle: true);
    }

    private void ShowDirectory()
    {
        Tabs.Show(DisksTab);
        Frame.SidePanelState = SidePanelState.Open;
        DirectoryTree.Focus();
    }

    // The strip has no room for a tree. Open, the tree keeps some room in a low window.
    private void LayOutSide()
    {
        bool open = Frame.SidePanelState == SidePanelState.Open;
        DirectoryEdge.IsVisible = open;
        DirectoryHeading.IsVisible = open;
        DirectoryTree.IsVisible = open;
        SideParts.RowDefinitions[0].MaxHeight = open ? Math.Max(SmallestTree / 2, SideParts.Bounds.Height - SmallestTree) : double.PositiveInfinity;
        if (!open)
        {
            // The strip shows all its icons, also when the line was dragged up.
            SideParts.RowDefinitions[0].Height = GridLength.Auto;
        }
    }

    // Builds the tree again from the list. Open lines stay open and the selected line stays selected, by address.
    private void RefreshTree()
    {
        HashSet<string> closed = new HashSet<string>(FilePaths.Comparer);
        HashSet<string> open = new HashSet<string>(StringComparer.Ordinal);
        NoteExpanded(_tree, open);
        for (int i = 0; i < _tree.Count; i++)
        {
            if (!_tree[i].IsExpanded)
            {
                closed.Add(_tree[i].Address);
            }
        }

        string? selected = SelectedNode?.Address;
        _tree = DirectoryNode.Build(_rows, _added);
        for (int i = 0; i < _tree.Count; i++)
        {
            // A new top line starts open: what was just added is what the person wants to see.
            if (!closed.Contains(_tree[i].Address))
            {
                _tree[i].IsExpanded = true;
            }
        }

        Expand(_tree, open);
        _filling = true;
        DirectoryTree.ItemsSource = _tree;
        DirectoryNode? again = selected == null ? null : FindNode(_tree, selected);
        DirectoryTree.SelectedItem = again;
        _filling = false;
        List<int> way = new List<int>();
        if (again != null && FindWay(_tree, again, way, open: false))
        {
            BringIntoView(way);
        }
    }

    private static void NoteExpanded(IReadOnlyList<DirectoryNode> nodes, HashSet<string> open)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            // What is below a closed line was never looked at, or does not show; asking for it would build it.
            if (nodes[i].IsExpanded)
            {
                open.Add(nodes[i].Address);
                NoteExpanded(nodes[i].Children, open);
            }
        }
    }

    private static void Expand(IReadOnlyList<DirectoryNode> nodes, HashSet<string> open)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            if (open.Contains(nodes[i].Address))
            {
                nodes[i].IsExpanded = true;
            }

            if (nodes[i].IsExpanded)
            {
                Expand(nodes[i].Children, open);
            }
        }
    }

    private void OnNodeSelected(object? sender, SelectionChangedEventArgs e)
    {
        if (_filling || SelectedNode == null)
        {
            return;
        }

        DiskRow? disk = SelectedNode.Disk;
        if (disk != null && !_shown.Contains(disk))
        {
            // The group picked above the tree hides this disk in the list: show all disks.
            _filter = DiskFilter.All;
            DirectoryNode picked = SelectedNode;
            _filling = true;
            DiskGrid.SelectedItem = null;
            _filling = false;
            Refresh(sameDisks: true);
            _filling = true;
            DirectoryTree.SelectedItem = picked;
            _filling = false;
        }

        _filling = true;
        DiskGrid.SelectedItem = disk;
        if (disk != null)
        {
            DiskGrid.ScrollIntoView(disk, null);
        }

        _filling = false;
        ShowSelected();
    }

    // Marks the disk that is selected in the list in the tree too. Something already selected on that disk stays. A
    // disk below a closed line is not marked: folders that were closed stay closed.
    private void SelectInTree(DiskRow? disk)
    {
        if (disk == null || SelectedNode?.Disk == disk)
        {
            return;
        }

        DirectoryNode? node = FindNode(_tree, disk.Path);
        List<int> way = new List<int>();
        bool inSight = node != null && FindWay(_tree, node, way, open: false);
        if (inSight)
        {
            BringIntoView(way);
        }

        _filling = true;
        DirectoryTree.SelectedItem = inSight ? node : null;
        _filling = false;
    }

    // The lower half: the folder or file selected in the tree, otherwise the selected disk.
    private void ShowSelected()
    {
        DirectoryNode? node = SelectedNode;
        if (node == null || node.Kind == DirectoryNodeKind.Disk)
        {
            ShowDetail(SelectedRow);
            return;
        }

        ShowPages(node.File?.State == ScannedFileState.Infected ? [VirusPages.OfFile(node.File.Detail)] : []);
        DetailHeading.Text = node.Name + (node.Note.Length == 0 ? string.Empty : " - " + node.Note);
        DetailText.Text = node.Report();
    }

    private void SelectNode(DirectoryNode node)
    {
        List<int> way = new List<int>();
        if (FindWay(_tree, node, way, open: true))
        {
            BringIntoView(way);
        }

        DirectoryTree.SelectedItem = node;
    }

    // Finds the place of a line, as the number of the line at each level. With open it opens every line above it;
    // without, a line below a closed one is not found.
    private static bool FindWay(IReadOnlyList<DirectoryNode> nodes, DirectoryNode target, List<int> way, bool open)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            way.Add(i);
            if (nodes[i] == target)
            {
                return true;
            }

            if ((open || nodes[i].IsExpanded) && MayHold(nodes[i], target.Address) && FindWay(nodes[i].Children, target, way, open))
            {
                nodes[i].IsExpanded = true;
                return true;
            }

            way.RemoveAt(way.Count - 1);
        }

        return false;
    }

    // Only the lines on screen exist as controls, so a line far away is reached level by level: each line on the way
    // goes to the top of the panel, which makes the controls of the lines right below it, and so on. Bringing a line
    // only just into view is not enough: it stands at the bottom edge then, and what is below it does not exist yet.
    private void BringIntoView(List<int> way)
    {
        DirectoryTree.UpdateLayout();
        Control? target = DirectoryTree;
        for (int i = 0; i < way.Count && target != null; i++)
        {
            target = (target as ItemsControl)?.ContainerFromIndex(way[i]);
        }

        // Already there, or right beside what is shown: move no more than needed.
        ScrollViewer? scroll = DirectoryTree.FindDescendantOfType<ScrollViewer>();
        if (target != null || scroll == null)
        {
            target?.BringIntoView();
            return;
        }

        ItemsControl? level = DirectoryTree;
        for (int i = 0; i < way.Count && level != null; i++)
        {
            level = BringToTop(level, way[i], scroll) as ItemsControl;
        }
    }

    // The panel guesses the height of lines that were never drawn and corrects itself in the next layout, which moves
    // everything. So the place is looked at again after each move, until the line stands still at the top, or as near
    // to it as the end of the tree allows.
    private Control? BringToTop(ItemsControl level, int index, ScrollViewer scroll)
    {
        const int MostMoves = 20;
        Control? line = null;
        for (int move = 0; move < MostMoves; move++)
        {
            line = level.ContainerFromIndex(index);
            if (line == null)
            {
                level.ScrollIntoView(index);
                DirectoryTree.UpdateLayout();
                continue;
            }

            double before = scroll.Offset.Y;
            double off = line.TranslatePoint(default, scroll)?.Y ?? 0;
            scroll.Offset = new Vector(scroll.Offset.X, before + off);
            DirectoryTree.UpdateLayout();
            if (Math.Abs(scroll.Offset.Y - before) < 1)
            {
                break;
            }
        }

        return line;
    }

    private DirectoryNode NodeAt(string address)
        => FindNode(_tree, address) ?? throw new ArgumentException("There is no line " + address + " in the Directory tree.");

    private static DirectoryNode? FindNode(IReadOnlyList<DirectoryNode> nodes, string address)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            if (string.Equals(nodes[i].Address, address, FilePaths.Comparison))
            {
                return nodes[i];
            }

            if (MayHold(nodes[i], address))
            {
                DirectoryNode? found = FindNode(nodes[i].Children, address);
                if (found != null)
                {
                    return found;
                }
            }
        }

        return null;
    }

    // Only the lines on the way are opened up, so a search does not build the files of every disk.
    private static bool MayHold(DirectoryNode node, string address) => node.Kind switch
    {
        DirectoryNodeKind.Folder => DirectoryNode.IsInside(address, node.Address),
        DirectoryNodeKind.AmigaFile => false,
        _ => address.StartsWith(node.Address + "/", FilePaths.Comparison),
    };

    private string ListNodes(string? address)
    {
        IReadOnlyList<DirectoryNode> nodes = address == null ? _tree : NodeAt(address).Children;
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < nodes.Count; i++)
        {
            text.Append(nodes[i].Kind).Append('\t').Append(nodes[i].Address).Append('\t').Append(nodes[i].Note).Append('\n');
        }

        return text.Length == 0 ? "Nothing here." : text.ToString();
    }

    private void ScanNode()
    {
        DirectoryNode? node = SelectedNode;
        if (node == null)
        {
            SetError("Select a folder or disk in the Directory tree first.");
            return;
        }

        List<DiskRow> disks = new List<DiskRow>();
        node.AddDisks(disks);
        List<string> paths = new List<string>(disks.Count);
        for (int i = 0; i < disks.Count; i++)
        {
            paths.Add(disks[i].Path);
        }

        Run(() => ScanAsync(paths));
    }

    // Takes every disk below the folder off the list.
    private void RemoveFolder(DirectoryNode node)
    {
        List<DiskRow> disks = new List<DiskRow>();
        node.AddDisks(disks);
        HashSet<DiskRow> gone = new HashSet<DiskRow>(disks);
        _rows.RemoveAll(gone.Contains);
        ForgetEmptyFolders();
        Refresh();
        Frame.StatusText = "Removed " + (disks.Count == 1 ? disks[0].FileName : disks.Count.ToString("N0", CultureInfo.InvariantCulture) + " disk images")
            + " from the list. No file is changed.";
    }

    // An added folder without a disk left in the list is forgotten, so it does not come back as a top line for
    // something that is added later.
    private void ForgetEmptyFolders()
    {
        for (int i = _added.Count - 1; i >= 0; i--)
        {
            bool used = false;
            for (int r = 0; r < _rows.Count && !used; r++)
            {
                used = DirectoryNode.IsInside(_rows[r].Folder, _added[i]);
            }

            if (!used)
            {
                _added.RemoveAt(i);
            }
        }
    }
}
