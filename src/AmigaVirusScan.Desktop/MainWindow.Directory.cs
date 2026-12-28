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
using Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

// The Directory page: the disks in the list as a tree, by the address they were added from, with the files on them.
public partial class MainWindow
{
    private const string DirectoryKey = "Directory";

    // The folders that were added, and the folders of files that were added one by one. They become the top lines.
    private readonly List<string> _added = new();

    // The top lines on screen. The tree is built again when the list changes; which lines are open is read from the old one.
    private List<DirectoryNode> _tree = new();

    private bool _showTree;

    /// <summary>
    /// Gets a value indicating whether the Directory tree is shown in place of the list.
    /// </summary>
    internal bool ShowsDirectory => _showTree;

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

        AddCommand("ui.directory.show", "Shows the disks in the list as a tree: the folders they were added from, the disks, and the files on them.", ShowDirectory);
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
        if (_showTree)
        {
            return;
        }

        DiskRow? selected = SelectedRow;
        _showTree = true;
        _filter = DiskFilter.All;
        Refresh();
        if (selected != null)
        {
            SelectNode(NodeAt(selected.Path));
        }
    }

    // Builds the tree again from the list. Open lines stay open and the selected line stays selected, by address.
    private void RefreshTree()
    {
        HashSet<string> closed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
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

        ShowNode(again);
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
        if (!_filling)
        {
            ShowNode(SelectedNode);
        }
    }

    private void ShowNode(DirectoryNode? node)
    {
        if (node == null)
        {
            DetailHeading.Text = "Select a folder, disk or file to see what was found";
            DetailText.Text = string.Empty;
            return;
        }

        if (node.Kind == DirectoryNodeKind.Disk)
        {
            ShowDetail(node.Disk);
            return;
        }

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

    // Only the lines on screen exist as controls, so a line far away is reached level by level: each scroll makes the
    // control of one line, and that one holds the next level.
    private void BringIntoView(List<int> way)
    {
        ItemsControl? level = DirectoryTree;
        for (int i = 0; i < way.Count && level != null; i++)
        {
            DirectoryTree.UpdateLayout();
            level.ScrollIntoView(way[i]);
            level = level.ContainerFromIndex(way[i]) as ItemsControl;
        }
    }

    private DirectoryNode NodeAt(string address)
        => FindNode(_tree, address) ?? throw new ArgumentException("There is no line " + address + " in the Directory tree.");

    private static DirectoryNode? FindNode(IReadOnlyList<DirectoryNode> nodes, string address)
    {
        for (int i = 0; i < nodes.Count; i++)
        {
            if (string.Equals(nodes[i].Address, address, StringComparison.OrdinalIgnoreCase))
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
        _ => address.StartsWith(node.Address + "/", StringComparison.OrdinalIgnoreCase),
    };

    private string ListNodes(string? address)
    {
        // The tree is only kept up to date while it is on screen.
        IReadOnlyList<DirectoryNode> nodes = _showTree ? _tree : DirectoryNode.Build(_rows, _added);
        if (address != null)
        {
            DirectoryNode node = FindNode(nodes, address) ?? throw new ArgumentException("There is no line " + address + " in the Directory tree.");
            nodes = node.Children;
        }

        StringBuilder text = new StringBuilder();
        for (int i = 0; i < nodes.Count; i++)
        {
            text.Append(nodes[i].Kind).Append('\t').Append(nodes[i].Address).Append('\t').Append(nodes[i].Note).Append('\n');
        }

        return text.Length == 0 ? "Nothing here." : text.ToString();
    }

    private void ScanNode()
    {
        DirectoryNode? node = _showTree ? SelectedNode : null;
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

    // Takes the selected disk, or every disk below the selected folder, off the list.
    private void RemoveNode()
    {
        DirectoryNode? node = SelectedNode;
        if (node == null)
        {
            return;
        }

        if (node.IsOnAmigaDisk)
        {
            Frame.StatusText = "This is a file or folder on a disk. Select the disk to remove it from the list.";
            return;
        }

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
