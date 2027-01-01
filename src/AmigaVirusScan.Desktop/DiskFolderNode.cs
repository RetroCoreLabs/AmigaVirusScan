//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Threading.Tasks;
using AmigaVirusScan.Core;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// A folder in the tree of a disk tab. What is in it is read when the folder above it is shown.
/// </summary>
internal sealed class DiskFolderNode : INotifyPropertyChanged
{
    private bool _isExpanded;
    private bool _isOpen;

    /// <summary>
    /// Initializes a new instance of the <see cref="DiskFolderNode"/> class.
    /// </summary>
    /// <param name="name">
    /// The name shown.
    /// </param>
    /// <param name="path">
    /// The path on the Amiga disk.
    /// </param>
    /// <param name="parent">
    /// The folder it is in; null for the disk itself.
    /// </param>
    public DiskFolderNode(string name, string path, DiskFolderNode? parent)
    {
        Name = name;
        Path = path;
        Parent = parent;
    }

    /// <summary>
    /// A delegate for <see cref="Expanded"/>.
    /// </summary>
    /// <param name="node">
    /// The folder that was opened.
    /// </param>
    public delegate void Opened(DiskFolderNode node);

    /// <inheritdoc/>
    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>
    /// Gets the name shown.
    /// </summary>
    public string Name { get; }

    /// <summary>
    /// Gets the path on the Amiga disk.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// Gets the folder it is in; null for the disk itself.
    /// </summary>
    public DiskFolderNode? Parent { get; }

    /// <summary>
    /// Gets the folders in it; empty until it is read.
    /// </summary>
    public ObservableCollection<DiskFolderNode> Children { get; } = new ObservableCollection<DiskFolderNode>();

    /// <summary>
    /// Gets or sets what is told that this folder was opened.
    /// </summary>
    public Opened? Expanded { get; set; }

    /// <summary>
    /// Gets or sets the reading of the folder; null when nobody asked for it yet.
    /// </summary>
    public Task? Reading { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the folders in it are being read as well, or were read.
    /// </summary>
    public bool IsLookedAhead { get; set; }

    /// <summary>
    /// Gets or sets everything in the folder; empty until it is read, and when it cannot be read.
    /// </summary>
    public IReadOnlyList<DiskItem> Items { get; set; } = [];

    /// <summary>
    /// Gets or sets why the folder cannot be read; null when it can.
    /// </summary>
    public string? Error { get; set; }

    /// <summary>
    /// Gets or sets what is missing from the list on a damaged disk; empty when it is complete.
    /// </summary>
    public string Damage { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether this is the folder whose files are in the list.
    /// </summary>
    public bool IsOpen
    {
        get => _isOpen;
        set
        {
            if (_isOpen != value)
            {
                _isOpen = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsOpen)));
            }
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether the folders in it are shown.
    /// </summary>
    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (_isExpanded == value)
            {
                return;
            }

            _isExpanded = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsExpanded)));
            if (value)
            {
                Expanded?.Invoke(this);
            }
        }
    }
}
