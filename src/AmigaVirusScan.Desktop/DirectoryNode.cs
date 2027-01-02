//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using AmigaVirusScan.Core;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// What a line in the Directory tree stands for.
/// </summary>
internal enum DirectoryNodeKind
{
    /// <summary>
    /// A folder on this computer or the network with disk images in or below it.
    /// </summary>
    Folder,

    /// <summary>
    /// A disk image.
    /// </summary>
    Disk,

    /// <summary>
    /// A folder on an Amiga disk.
    /// </summary>
    AmigaFolder,

    /// <summary>
    /// A file on an Amiga disk.
    /// </summary>
    AmigaFile,
}

/// <summary>
/// One line in the Directory tree: a folder, a disk image, or a folder or file on an Amiga disk.
/// </summary>
/// <remarks>
/// The folders and disks are built from the list, so a folder without a listed disk image is never there. What
/// is on a disk is built the first time its line is opened: a list of a thousand disks holds more than sixty
/// thousand files.
/// </remarks>
internal sealed class DirectoryNode : INotifyPropertyChanged
{
    private readonly List<DirectoryNode> _children = new List<DirectoryNode>();

    // The files below an Amiga folder or disk that are not made into lines yet; null when they are.
    private List<ScannedFile>? _files;

    private bool _isExpanded;

    private DirectoryNode(DirectoryNodeKind kind, string name, string address)
    {
        Kind = kind;
        Name = name;
        Address = address;
    }

    /// <inheritdoc/>
    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>
    /// Gets or sets a value indicating whether the line is open and shows what is below it.
    /// </summary>
    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (_isExpanded != value)
            {
                _isExpanded = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsExpanded)));
            }
        }
    }

    /// <summary>
    /// Gets what the line stands for.
    /// </summary>
    public DirectoryNodeKind Kind { get; }

    /// <summary>
    /// Gets the text of the line: a name, or the full address for the top line of something that was added.
    /// </summary>
    public string Name { get; }

    /// <summary>
    /// Gets the full address: the path of the folder or image, and for something on an Amiga disk the path of the image
    /// followed by the path on the disk.
    /// </summary>
    public string Address { get; }

    /// <summary>
    /// Gets the tip over the line: the full address, and the text after the name.
    /// </summary>
    public string Tip => DiskReport.Visible(Address) + (Note.Length == 0 ? string.Empty : "\n" + Note);

    /// <summary>
    /// Gets the disk image the line is, or is on; null for a folder of images.
    /// </summary>
    public DiskRow? Disk { get; private init; }

    /// <summary>
    /// Gets the result of the file on the Amiga disk; null for anything else, except a folder that could not be read.
    /// </summary>
    public ScannedFile? File { get; private init; }

    /// <summary>
    /// Gets the text after the name: the verdict, the virus, or how many are infected.
    /// </summary>
    public string Note { get; private set; } = string.Empty;

    /// <summary>
    /// Gets a value indicating whether everything here was checked and nothing was found (green dot).
    /// </summary>
    public bool IsGood { get; private set; }

    /// <summary>
    /// Gets a value indicating whether something here needs a look (amber dot).
    /// </summary>
    public bool IsWarning { get; private set; }

    /// <summary>
    /// Gets a value indicating whether there is a virus or something unreadable here (red dot).
    /// </summary>
    public bool IsFault { get; private set; }

    /// <summary>
    /// Gets what the line is, for its picture and colour.
    /// </summary>
    public ItemKind Tile => Kind switch
    {
        DirectoryNodeKind.Disk => FileKinds.Of(Disk!),
        DirectoryNodeKind.AmigaFile => FileKinds.Of(File!.Path),
        _ => ItemKind.UserFolder,
    };

    /// <summary>
    /// Gets the state the dot in the corner of the picture shows.
    /// </summary>
    public ItemStatus Status => IsFault ? ItemStatus.Fault : IsWarning ? ItemStatus.Warning : IsGood ? ItemStatus.On : ItemStatus.None;

    /// <summary>
    /// Gets a value indicating whether the line is something on an Amiga disk.
    /// </summary>
    public bool IsOnAmigaDisk => Kind is DirectoryNodeKind.AmigaFolder or DirectoryNodeKind.AmigaFile;

    /// <summary>
    /// Gets the lines below this one.
    /// </summary>
    public IReadOnlyList<DirectoryNode> Children
    {
        get
        {
            if (_files != null)
            {
                List<ScannedFile> files = _files;
                _files = null;
                AddAmigaLevel(files);
            }

            return _children;
        }
    }

    /// <summary>
    /// Builds the tree of the disks in the list.
    /// </summary>
    /// <param name="rows">
    /// The disks.
    /// </param>
    /// <param name="added">
    /// The folders that were added, and the folders of files that were added one by one. Each is a top line, unless it is
    /// inside another one of them.
    /// </param>
    /// <returns>
    /// The top lines, in the order of the alphabet.
    /// </returns>
    public static List<DirectoryNode> Build(IReadOnlyList<DiskRow> rows, IReadOnlyList<string> added)
    {
        List<DirectoryNode> top = new List<DirectoryNode>();
        Dictionary<string, DirectoryNode> folders = new Dictionary<string, DirectoryNode>(FilePaths.Comparer);
        Dictionary<string, string> homes = new Dictionary<string, string>(FilePaths.Comparer);
        for (int i = 0; i < rows.Count; i++)
        {
            if (!homes.TryGetValue(rows[i].Folder, out string? home))
            {
                home = HomeOf(rows[i].Folder, added);
                homes.Add(rows[i].Folder, home);
            }

            FolderFor(rows[i].Folder, home, folders, top)._children.Add(OfDisk(rows[i]));
        }

        Sort(top);
        for (int i = 0; i < top.Count; i++)
        {
            top[i].FinishFolder();
        }

        return top;
    }

    /// <summary>
    /// Tells whether a folder is another folder or inside it.
    /// </summary>
    /// <param name="folder">
    /// The folder.
    /// </param>
    /// <param name="outer">
    /// The folder it may be in.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when it is. Letter case counts where the file system tells it apart, see <see cref="FilePaths"/>.
    /// </returns>
    public static bool IsInside(string folder, string outer)
        => FilePaths.IsInside(folder, outer);

    /// <summary>
    /// Adds the disks at or below this line to a list.
    /// </summary>
    /// <param name="disks">
    /// The list. Something on an Amiga disk adds the disk it is on.
    /// </param>
    public void AddDisks(List<DiskRow> disks)
    {
        if (Disk != null)
        {
            disks.Add(Disk);
            return;
        }

        for (int i = 0; i < _children.Count; i++)
        {
            _children[i].AddDisks(disks);
        }
    }

    /// <summary>
    /// Builds the text about the line for the detail pane.
    /// </summary>
    /// <returns>
    /// The text.
    /// </returns>
    public string Report()
    {
        if (Kind == DirectoryNodeKind.Disk)
        {
            return Disk!.Report();
        }

        if (File != null)
        {
            string text = Note + "\n\n"
                + "File  : " + DiskReport.Visible(File.Path) + "\n"
                + "Disk  : " + Disk!.Path + "\n";
            return File.IsFolder ? text : text + "Size  : " + File.Size.ToString("N0", CultureInfo.InvariantCulture) + " bytes\n"
                + (File.IsScrambled ? "\nThe Saddam virus has scrambled this file on the disk. It was unscrambled in memory and then checked. An Amiga without the virus cannot read it.\n" : string.Empty)
                + (File.Damage.Length > 0 ? "\n" + DamageText(File) + "\n" : string.Empty)
                + (File.IsUnpacked ? "\nThe file is packed by PowerPacker or by Rob Northen's program. It was unpacked in memory, and what came out was checked.\n" : string.Empty)
                + (File.State == ScannedFileState.Packed ? "\nThe file is packed and cannot be opened. A virus inside it is not found.\n" : string.Empty)
                + InsideText(File);
        }

        return (Note.Length == 0 ? string.Empty : Note + "\n\n") + Address + "\n";
    }

    // For what is in an archive on the disk, or in a disk image kept there as a file.
    private static string InsideText(ScannedFile file)
        => (file.IsOpened ? "\nThis file was opened, and the files in it were checked too.\n" : string.Empty)
            + (file.IsUnpacked && file.State == ScannedFileState.Infected ? "\nA packed file is only read, never repaired.\n" : string.Empty)
            + (file.IsInside && !file.IsUnpacked && file.State == ScannedFileState.Infected ? "\nIt lies in an archive or in a disk image. What is in those is only read, never repaired.\n" : string.Empty);

    private static string DamageText(ScannedFile file)
        => "It was checked, but it is not the file it once was: " + DiskReport.Visible(file.Damage).TrimEnd('.') + ". A virus in the lost part is not found.";

    // The outermost folder that was added and holds this one.
    private static string HomeOf(string folder, IReadOnlyList<string> added)
    {
        string home = folder;
        for (int i = 0; i < added.Count; i++)
        {
            if (added[i].Length < home.Length && IsInside(folder, added[i]))
            {
                home = added[i];
            }
        }

        return home;
    }

    // The line of a folder on this computer, made together with the folders between it and the one that was added.
    private static DirectoryNode FolderFor(string folder, string home, Dictionary<string, DirectoryNode> folders, List<DirectoryNode> top)
    {
        if (folders.TryGetValue(folder, out DirectoryNode? known))
        {
            return known;
        }

        string? parent = folder.Length > home.Length ? System.IO.Path.GetDirectoryName(folder) : null;
        DirectoryNode node = new DirectoryNode(DirectoryNodeKind.Folder, parent == null ? folder : System.IO.Path.GetFileName(folder), folder);
        folders.Add(folder, node);
        if (parent == null)
        {
            top.Add(node);
        }
        else
        {
            FolderFor(parent, home, folders, top)._children.Add(node);
        }

        return node;
    }

    private static DirectoryNode OfDisk(DiskRow row) => new DirectoryNode(DirectoryNodeKind.Disk, row.FileName, row.Path)
    {
        Disk = row,
        _files = row.Disk?.Files == null ? null : new List<ScannedFile>(row.Disk.Files.All),
        Note = row.VerdictWord + (row.HasInfectedFiles ? ", " + Count(row.InfectedFiles.Count, "infected file", "infected files") : string.Empty),
        IsGood = row.IsGood,
        IsWarning = row.IsWarning,
        IsFault = row.IsFault,
    };

    // Sorts what is in the folder and sums up its disks. The worst one gives the colour.
    private void FinishFolder()
    {
        if (Kind != DirectoryNodeKind.Folder)
        {
            return;
        }

        Sort(_children);
        for (int i = 0; i < _children.Count; i++)
        {
            _children[i].FinishFolder();
        }

        List<DiskRow> disks = new List<DiskRow>();
        AddDisks(disks);
        int viruses = 0;
        int notScanned = 0;
        int unreadable = 0;
        int warnings = 0;
        for (int i = 0; i < disks.Count; i++)
        {
            viruses += disks[i].Group == DiskFilter.Virus ? 1 : 0;
            unreadable += disks[i].Group == DiskFilter.Unreadable ? 1 : 0;
            notScanned += disks[i].IsScanned ? 0 : 1;
            warnings += disks[i].IsWarning ? 1 : 0;
        }

        Note = Count(disks.Count, "disk", "disks")
            + (viruses == 0 ? string.Empty : ", " + viruses.ToString("N0", CultureInfo.InvariantCulture) + " with a virus")
            + (unreadable == 0 ? string.Empty : ", " + unreadable.ToString("N0", CultureInfo.InvariantCulture) + " could not be read")
            + (notScanned == 0 ? string.Empty : ", " + notScanned.ToString("N0", CultureInfo.InvariantCulture) + " not scanned");
        IsFault = viruses + unreadable > 0;
        IsWarning = !IsFault && warnings > 0;
    }

    // Makes the lines right below this one from the files at any depth below it.
    private void AddAmigaLevel(List<ScannedFile> files)
    {
        int skip = Kind == DirectoryNodeKind.Disk ? 0 : AmigaPathLength;
        Dictionary<string, DirectoryNode> folders = new Dictionary<string, DirectoryNode>(StringComparer.Ordinal);
        for (int i = 0; i < files.Count; i++)
        {
            ScannedFile file = files[i];
            string rest = file.Path.Length > skip ? file.Path.Substring(skip + 1) : string.Empty;
            int slash = rest.IndexOf('/');
            if (slash < 0 && file.IsOpened)
            {
                // An archive or disk image that was opened is a line with lines below it. It comes before its files.
                DirectoryNode opened = OfFile(file, rest);
                folders[rest] = opened;
                _children.Add(opened);
                continue;
            }

            if (slash < 0)
            {
                // The root itself, when it could not be read, has no name.
                _children.Add(OfFile(file, rest.Length == 0 ? "/" : rest));
                continue;
            }

            string name = rest.Substring(0, slash);
            if (!folders.TryGetValue(name, out DirectoryNode? folder))
            {
                string path = file.Path.Substring(0, skip + 1 + slash);
                folder = new DirectoryNode(DirectoryNodeKind.AmigaFolder, DiskReport.Visible(name), Disk!.Path + path)
                {
                    Disk = Disk,
                    AmigaPathLength = path.Length,
                    _files = new List<ScannedFile>(),
                };
                folders.Add(name, folder);
                _children.Add(folder);
            }

            folder._files!.Add(file);
        }

        for (int i = 0; i < _children.Count; i++)
        {
            if (_children[i]._files is { Count: 0 })
            {
                _children[i]._files = null; // an opened archive without a file
            }
            else if (_children[i]._files != null)
            {
                _children[i].SumUpFiles();
            }
        }

        Sort(_children);
    }

    // The length of the path on the Amiga disk, for a folder there.
    private int AmigaPathLength { get; init; }

    private DirectoryNode OfFile(ScannedFile file, string name) => new DirectoryNode(
        file.IsFolder || file.IsOpened ? DirectoryNodeKind.AmigaFolder : DirectoryNodeKind.AmigaFile, DiskReport.Visible(name), Disk!.Path + file.Path)
    {
        Disk = Disk,
        AmigaPathLength = file.IsOpened ? file.Path.Length : 0,
        _files = file.IsOpened ? new List<ScannedFile>() : null,
        File = file,
        Note = NoteOf(file),
        IsGood = file.State == ScannedFileState.NoVirus && !file.IsScrambled && file.Damage.Length == 0,
        IsWarning = file.State is ScannedFileState.NotChecked or ScannedFileState.Suspicious || ((file.IsScrambled || file.Damage.Length > 0) && file.State != ScannedFileState.Infected),
        IsFault = file.State == ScannedFileState.Infected,
    };

    private static string NoteOf(ScannedFile file)
    {
        string scrambled = file.IsScrambled ? "scrambled by the Saddam virus; " : string.Empty;
        scrambled += file.Damage.Length > 0 ? "damaged; " : string.Empty;
        return file.State switch
        {
            ScannedFileState.Infected => scrambled + file.Detail,
            ScannedFileState.NotChecked => "not checked: " + DiskReport.Visible(file.Detail),
            ScannedFileState.Packed => scrambled + "packed, not looked inside",
            ScannedFileState.Suspicious => "suspicious boot block: " + file.Detail,
            _ => scrambled.Length > 0 ? scrambled + "no virus found in it" : string.Empty,
        };
    }

    private void SumUpFiles()
    {
        // The archive or disk image itself, when the line is one.
        int infected = IsFault ? 1 : 0;
        int doubtful = IsWarning ? 1 : 0;
        for (int i = 0; i < _files!.Count; i++)
        {
            infected += _files[i].State == ScannedFileState.Infected ? 1 : 0;
            doubtful += _files[i].State is ScannedFileState.NotChecked or ScannedFileState.Suspicious || _files[i].IsScrambled || _files[i].Damage.Length > 0 ? 1 : 0;
        }

        Note = infected == 0 || IsFault ? Note : Count(infected, "infected file", "infected files");
        IsFault = infected > 0;
        IsWarning = infected == 0 && doubtful > 0;
        IsGood = infected == 0 && doubtful == 0;
    }

    // Folders first, then by name.
    private static void Sort(List<DirectoryNode> nodes) => nodes.Sort((a, b) =>
    {
        bool aFolder = a.Kind is DirectoryNodeKind.Folder or DirectoryNodeKind.AmigaFolder;
        bool bFolder = b.Kind is DirectoryNodeKind.Folder or DirectoryNodeKind.AmigaFolder;
        return aFolder != bFolder ? (aFolder ? -1 : 1) : StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name);
    });

    private static string Count(int number, string one, string many)
        => number.ToString("N0", CultureInfo.InvariantCulture) + " " + (number == 1 ? one : many);
}
