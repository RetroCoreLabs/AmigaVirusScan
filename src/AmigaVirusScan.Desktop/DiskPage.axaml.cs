//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml.MarkupExtensions;
using Avalonia.Media;
using Avalonia.VisualTree;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The tab with the files of one disk image: the folders, the files of the chosen folder, and the content of the chosen
/// file as text or hex.
/// </summary>
/// <remarks>
/// Reading is done in the background, so a slow or large disk never stops the window. Copying is done by the window,
/// which asks the questions.
/// </remarks>
internal sealed partial class DiskPage : UserControl
{
    // How far the pointer moves with the button down before it counts as dragging.
    private const double DragDistance = 6;

    private static readonly FuncDataTemplate<string> s_textLine = new((line, _) => Line(line));

    private static readonly FuncDataTemplate<string> s_hexLine = new((line, _) => HexLine(line));

    private readonly DiskBrowser _disk;
    private readonly DiskFolderNode _top;

    // The lines of the list. The list itself stays the same, so the order the user picked stays too.
    private readonly ObservableCollection<DiskFileRow> _lines = new();
    private readonly Dictionary<string, ScannedFile> _scan = new(StringComparer.Ordinal);
    private DiskScanResult? _scanned;
    private DiskFolderNode _folder;

    // The newest request wins: a folder or file that is read slowly must not be shown over one chosen later.
    private int _folderRequest;
    private int _fileRequest;

    // True while the program itself changes a selection.
    private bool _filling;
    private bool _closed;

    // The view the user picked; null chooses by what is in the file.
    private bool? _hexPicked;
    private DiskContent? _content;
    private CancellationTokenSource? _copying;

    private PointerPressedEventArgs? _pressed;
    private Point _pressedAt;
    private List<DiskItem> _pressedItems = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="DiskPage"/> class.
    /// </summary>
    /// <param name="disk">
    /// The opened disk. The page closes it in <see cref="CloseDisk"/>.
    /// </param>
    public DiskPage(DiskBrowser disk)
    {
        InitializeComponent();
        _disk = disk;
        _top = new DiskFolderNode(disk.Label.Length == 0 ? Path.GetFileName(disk.Path) : DiskReport.Visible(disk.Label), "/", null);
        _folder = _top;
        _top.Expanded = opened => _ = ReadAsync(opened);
        FolderTree.ItemsSource = new[] { _top };
        FolderTree.SelectionChanged += OnFolderSelected;
        FileGrid.ItemsSource = _lines;
        SetOrder();
        FileGrid.SelectionChanged += OnFileSelected;
        FileGrid.DoubleTapped += OnFileDoubleTapped;
        FileGrid.AddHandler(KeyDownEvent, OnFileKey, RoutingStrategies.Tunnel);
        FileGrid.AddHandler(PointerPressedEvent, OnFilePressed, RoutingStrategies.Tunnel);
        FileMenu.Opening += (_, _) =>
        {
            int files = SelectedFiles().Count;
            RenameItem.IsEnabled = files == 1;
            DeleteItem.IsEnabled = files > 0;
            UnscrambleItem.IsEnabled = CanHaveScrambled();
        };
        FileGrid.AddHandler(PointerMovedEvent, OnFileMoved, RoutingStrategies.Tunnel);
        FileGrid.AddHandler(PointerReleasedEvent, (_, _) => _pressed = null, RoutingStrategies.Tunnel);
        Lines.AddHandler(KeyDownEvent, OnLineKey, RoutingStrategies.Tunnel);
        ShowFile(null);
        _top.IsExpanded = true;
    }

    /// <summary>
    /// Tells that the user started to drag files out of the list.
    /// </summary>
    /// <param name="pressed">
    /// The press the drag began with.
    /// </param>
    /// <param name="items">
    /// What is dragged.
    /// </param>
    public delegate void Dragging(PointerPressedEventArgs pressed, IReadOnlyList<DiskItem> items);

    /// <summary>
    /// Gets or sets what is told that a drag has begun.
    /// </summary>
    public Dragging? DragStarted { get; set; }

    /// <summary>
    /// Gets the opened disk.
    /// </summary>
    public DiskBrowser Disk => _disk;

    /// <summary>
    /// Gets the path of the folder that is shown.
    /// </summary>
    public string Folder => _folder.Path;

    /// <summary>
    /// Gets everything in the folder that is shown.
    /// </summary>
    public IReadOnlyList<DiskItem> Items => _folder.Items;

    /// <summary>
    /// Gets the lines of the file list, in the order they were made.
    /// </summary>
    public IReadOnlyList<DiskFileRow> Rows { get; private set; } = [];

    /// <summary>
    /// Gets the lines of the file shown below, as text or hex.
    /// </summary>
    public IReadOnlyList<string> ShownLines { get; private set; } = [];

    /// <summary>
    /// Gets a value indicating whether the file is shown as hex.
    /// </summary>
    public bool IsHex { get; private set; }

    /// <summary>
    /// Gets the page about the virus in the chosen file; null when it has none.
    /// </summary>
    public VirusPage? Virus { get; private set; }

    /// <summary>
    /// Gets a value indicating whether files of this disk are being copied.
    /// </summary>
    public bool IsCopying => _copying != null;

    /// <summary>
    /// Gets a value indicating whether a folder or file is being read.
    /// </summary>
    public bool IsReading { get; private set; }

    /// <summary>
    /// Gets the files and folders that are selected.
    /// </summary>
    /// <returns>
    /// The selected ones, in the order they were selected.
    /// </returns>
    public List<DiskItem> SelectedItems()
    {
        IList selected = FileGrid.SelectedItems;
        List<DiskItem> items = new List<DiskItem>(selected.Count);
        for (int i = 0; i < selected.Count; i++)
        {
            if (selected[i] is DiskFileRow row)
            {
                items.Add(row.Item);
            }
        }

        return items;
    }

    /// <summary>
    /// Gets the selected files that can be renamed and deleted.
    /// </summary>
    /// <returns>
    /// The files, without folders and without those of which the disk has another with the same name.
    /// </returns>
    internal List<DiskItem> SelectedFiles()
    {
        List<DiskItem> files = SelectedItems();
        for (int i = files.Count - 1; i >= 0; i--)
        {
            if (files[i].IsFolder || files[i].WhyNot != null)
            {
                files.RemoveAt(i);
            }
        }

        return files;
    }

    /// <summary>
    /// Tells whether a selected file is scrambled by the Saddam virus, or may be because the disk was not scanned.
    /// </summary>
    /// <returns>
    /// False when it is known that there is nothing to unscramble, and on a hard disk or in an archive, where it cannot be done.
    /// </returns>
    internal bool CanHaveScrambled()
    {
        IList selected = FileGrid.SelectedItems;
        for (int i = 0; i < selected.Count && !Disk.IsHardDisk && !Disk.IsArchive; i++)
        {
            if (selected[i] is DiskFileRow { Item.IsFolder: false } row && row.Scanned?.IsScrambled != false)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Takes over what the last scan of this disk found.
    /// </summary>
    /// <param name="result">
    /// The result; null when the disk is not scanned.
    /// </param>
    public void SetScan(DiskScanResult? result)
    {
        if (ReferenceEquals(result, _scanned) && Rows.Count > 0)
        {
            return;
        }

        _scanned = result;
        _scan.Clear();
        IReadOnlyList<ScannedFile> files = result?.Files?.All ?? [];
        for (int i = 0; i < files.Count; i++)
        {
            _scan[files[i].Path] = files[i];
        }

        FillList(keepSelection: true);
    }

    /// <summary>
    /// Gives the virus the last scan found in a file, or in the files inside it when it is an archive or a disk image.
    /// </summary>
    /// <param name="path">
    /// The path on the Amiga disk.
    /// </param>
    /// <returns>
    /// The name of the virus, or null.
    /// </returns>
    public string? VirusOf(string path)
        => _scan.TryGetValue(path, out ScannedFile? file) && file.State == ScannedFileState.Infected ? file.Detail
            : file is { IsOpened: true } ? FirstVirusIn(path) : null;

    // An archive or disk image takes the viruses in it along when it is copied.
    private string? FirstVirusIn(string holder)
    {
        IReadOnlyList<InfectedFile> infected = _scanned?.Files?.Infected ?? [];
        for (int i = 0; i < infected.Count; i++)
        {
            if (infected[i].Path.StartsWith(holder + "/", StringComparison.Ordinal))
            {
                return infected[i].Check.Name;
            }
        }

        return null;
    }

    /// <summary>
    /// Shows a folder.
    /// </summary>
    /// <param name="path">
    /// The path on the Amiga disk. Capitals make no difference.
    /// </param>
    /// <param name="select">
    /// The name of the file or folder in it to select; null for none.
    /// </param>
    /// <returns>
    /// A task that ends when the folder is on screen.
    /// </returns>
    /// <exception cref="DirectoryNotFoundException">
    /// Thrown when there is no such folder.
    /// </exception>
    public async Task ShowFolderAsync(string path, string? select = null)
    {
        int request = ++_folderRequest;
        IsReading = true;
        try
        {
            string[] parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            DiskFolderNode node = _top;
            await ReadAsync(node);
            for (int i = 0; i < parts.Length; i++)
            {
                DiskFolderNode? next = null;
                for (int c = 0; c < node.Children.Count && next == null; c++)
                {
                    next = string.Equals(node.Children[c].Path, (node.Parent == null ? string.Empty : node.Path) + "/" + parts[i], StringComparison.OrdinalIgnoreCase) ? node.Children[c] : null;
                }

                node.IsExpanded = true;
                node = next ?? throw new DirectoryNotFoundException("There is no folder " + path + " on this disk.");
                await ReadAsync(node);
            }

            if (request != _folderRequest || _closed)
            {
                return;
            }

            _folder.IsOpen = false;
            _folder = node;
            node.IsOpen = true;
            _filling = true;
            FolderTree.SelectedItem = node;
            _filling = false;

            // The lines of folders that were just opened are made at the next layout.
            FolderTree.UpdateLayout();
            FolderTree.TreeContainerFromItem(node)?.BringIntoView();
            FillList(keepSelection: false);
            DiskFileRow? row = null;
            for (int i = 0; i < Rows.Count && select != null; i++)
            {
                row = string.Equals(Rows[i].Item.Name, select, StringComparison.OrdinalIgnoreCase) ? Rows[i] : row;
            }

            if (select != null && row == null)
            {
                throw new FileNotFoundException("There is no " + select + " in " + node.Path + " on this disk.");
            }

            if (row != null)
            {
                FileGrid.SelectedItem = row;
                FileGrid.ScrollIntoView(row, null);
            }
        }
        finally
        {
            if (request == _folderRequest)
            {
                IsReading = false;
            }
        }
    }

    /// <summary>
    /// Goes to the folder above, with the folder that was left selected.
    /// </summary>
    /// <returns>
    /// A task that ends when it is on screen.
    /// </returns>
    public Task ShowParentAsync()
        => _folder.Parent == null ? Task.CompletedTask : ShowFolderAsync(_folder.Parent.Path, _folder.Path.Substring(_folder.Path.LastIndexOf('/') + 1));

    /// <summary>
    /// Sets how files are shown. The choice stays for the next files.
    /// </summary>
    /// <param name="hex">
    /// True for hex, false for text.
    /// </param>
    public void SetView(bool hex)
    {
        _hexPicked = hex;
        ShowContent();
    }

    /// <summary>
    /// Marks the start of copying.
    /// </summary>
    /// <returns>
    /// The mark that stops it.
    /// </returns>
    public CancellationToken BeginCopy()
    {
        _copying = new CancellationTokenSource();
        ShowCopying();
        return _copying.Token;
    }

    /// <summary>
    /// Marks the end of copying.
    /// </summary>
    public void EndCopy()
    {
        _copying?.Dispose();
        _copying = null;
        ShowCopying();
        if (_closed)
        {
            _disk.Dispose();
        }
    }

    /// <summary>
    /// Stops copying after the file that is being copied.
    /// </summary>
    public void StopCopy() => _copying?.Cancel();

    /// <summary>
    /// Closes the image file. While files are copied, that is stopped first and the image closed after it.
    /// </summary>
    public void CloseDisk()
    {
        _closed = true;
        _folderRequest++;
        _fileRequest++;
        if (_copying != null)
        {
            _copying.Cancel();
            return;
        }

        _disk.Dispose();
    }

    private void ShowCopying()
    {
        CopyBar.IsVisible = IsCopying;
        StopButton.IsVisible = IsCopying;
        CopyButton.IsEnabled = !IsCopying;
        CopyAllButton.IsEnabled = !IsCopying;
    }

    // ---------------------------------------------------------------------------------------
    // folders
    // ---------------------------------------------------------------------------------------

    // Reads a folder, and then in the background the folders in it: the tree shows an arrow at those that have folders
    // of their own, and nobody can know which these are without looking into them.
    private async Task ReadAsync(DiskFolderNode node)
    {
        await LoadAsync(node);
        if (!node.IsLookedAhead)
        {
            node.IsLookedAhead = true;
            _ = LookAheadAsync(node);
        }
    }

    private async Task LookAheadAsync(DiskFolderNode node)
    {
        for (int i = 0; i < node.Children.Count && !_closed; i++)
        {
            await LoadAsync(node.Children[i]);
        }
    }

    private Task LoadAsync(DiskFolderNode node) => node.Reading ??= ReadNowAsync(node);

    private async Task ReadNowAsync(DiskFolderNode node)
    {
        try
        {
            (node.Items, node.Damage) = await Task.Run(() => (_disk.List(node.Path), _disk.DamageIn(node.Path)));
        }
        catch (Exception error) when (error is IOException or InvalidDataException || error is ObjectDisposedException && _closed)
        {
            node.Error = error.Message;
        }

        for (int i = 0; i < node.Items.Count; i++)
        {
            DiskItem item = node.Items[i];
            if (item.IsFolder && item.WhyNot == null)
            {
                DiskFolderNode child = new DiskFolderNode(DiskReport.Visible(item.Name), item.Path, node);
                child.Expanded = opened => _ = ReadAsync(opened);
                node.Children.Add(child);
            }
        }
    }

    private void OnFolderSelected(object? sender, SelectionChangedEventArgs e)
    {
        if (!_filling && FolderTree.SelectedItem is DiskFolderNode node && node != _folder && node.Path.Length > 0)
        {
            // Every folder in the tree was read from this disk, so it is there; what cannot be read is said in the list.
            _ = ShowFolderAsync(node.Path);
        }
    }

    // ---------------------------------------------------------------------------------------
    // the file list
    // ---------------------------------------------------------------------------------------

    private void FillList(bool keepSelection)
    {
        HashSet<string> selected = new HashSet<string>(StringComparer.Ordinal);
        List<DiskItem> before = keepSelection ? SelectedItems() : [];
        for (int i = 0; i < before.Count; i++)
        {
            selected.Add(before[i].Path);
        }

        List<DiskFileRow> rows = new List<DiskFileRow>(_folder.Items.Count);
        for (int i = 0; i < _folder.Items.Count; i++)
        {
            DiskItem item = _folder.Items[i];
            _scan.TryGetValue(item.Path, out ScannedFile? scanned);
            rows.Add(new DiskFileRow(item, item.IsFolder ? null : scanned, item.IsFolder || scanned is { IsOpened: true } ? InfectedIn(item.Path) : 0));
        }

        Rows = rows;
        _filling = true;
        FileGrid.SelectedItems.Clear();
        _lines.Clear();
        for (int i = 0; i < rows.Count; i++)
        {
            _lines.Add(rows[i]);
        }

        for (int i = 0; i < rows.Count; i++)
        {
            if (selected.Contains(rows[i].Item.Path))
            {
                FileGrid.SelectedItems.Add(rows[i]);
            }
        }

        _filling = false;
        PathText.Text = DiskReport.Visible(_folder.Path);
        DamageText.Text = _folder.Damage.Length == 0 ? string.Empty : "Files are missing here: " + _folder.Damage + ".";
        DamageText.IsVisible = _folder.Damage.Length > 0;
        UpButton.IsEnabled = _folder.Parent != null;
        ListHint.Text = _folder.Error != null ? "This folder cannot be read. " + _folder.Error : "This folder is empty.";
        ListHint.IsVisible = rows.Count == 0;
        OnFileSelected(null, null);
    }

    // A click on a heading sorts by that column, with the folders together. Size and date sort by their value.
    private void SetOrder()
    {
        Comparison<DiskFileRow>[] orders =
        [
            (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
            (a, b) => a.Item.Size.CompareTo(b.Item.Size),
            (a, b) => Nullable.Compare(a.Item.Changed, b.Item.Changed),
            (a, b) => string.CompareOrdinal(a.Protection, b.Protection),
            (a, b) => string.Compare(a.Scan, b.Scan, StringComparison.OrdinalIgnoreCase),
            (a, b) => string.Compare(a.Comment, b.Comment, StringComparison.OrdinalIgnoreCase),
        ];
        for (int i = 0; i < orders.Length; i++)
        {
            Comparison<DiskFileRow> order = orders[i];
            FileGrid.Columns[i].CustomSortComparer = new RowOrder<DiskFileRow>((a, b) =>
            {
                int first = b.Item.IsFolder.CompareTo(a.Item.IsFolder);
                first = first != 0 ? first : order(a, b);
                return first != 0 ? first : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
        }
    }

    private int InfectedIn(string folder)
    {
        int count = 0;
        IReadOnlyList<InfectedFile> infected = _scanned?.Files?.Infected ?? [];
        for (int i = 0; i < infected.Count; i++)
        {
            count += infected[i].Path.StartsWith(folder + "/", StringComparison.Ordinal) ? 1 : 0;
        }

        return count;
    }

    private void OnFileSelected(object? sender, SelectionChangedEventArgs? e)
    {
        if (!_filling)
        {
            _ = ReadFileAsync(FileGrid.SelectedItems.Count == 1 ? FileGrid.SelectedItem as DiskFileRow : null);
        }
    }

    private void OnFileDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (RowAt(e.Source)?.Item is { IsFolder: true, WhyNot: null } folder)
        {
            e.Handled = true;
            _ = ShowFolderAsync(folder.Path);
        }
    }

    // Before the grid sees them: it uses Enter to go one line down.
    private void OnFileKey(object? sender, KeyEventArgs e)
    {
        if (e.KeyModifiers != KeyModifiers.None)
        {
            return;
        }

        if (e.Key == Key.Enter && FileGrid.SelectedItem is DiskFileRow { Item: { IsFolder: true, WhyNot: null } folder })
        {
            e.Handled = true;
            _ = ShowFolderAsync(folder.Path);
        }
        else if (e.Key == Key.Back)
        {
            e.Handled = true;
            _ = ShowParentAsync();
        }
    }

    private static DiskFileRow? RowAt(object? source) => (source as Visual)?.FindAncestorOfType<DataGridRow>(includeSelf: true)?.DataContext as DiskFileRow;

    // ---------------------------------------------------------------------------------------
    // dragging out
    // ---------------------------------------------------------------------------------------

    // The grid selects only the line under the pointer as soon as the button goes down. When that line is one of
    // several that were selected, all of them are dragged, as in Explorer; so they are noted before the grid acts.
    private void OnFilePressed(object? sender, PointerPressedEventArgs e)
    {
        _pressed = null;
        if (e.GetCurrentPoint(FileGrid).Properties.IsLeftButtonPressed && RowAt(e.Source) is DiskFileRow row)
        {
            _pressed = e;
            _pressedAt = e.GetPosition(FileGrid);
            _pressedItems = SelectedItems();
            if (!_pressedItems.Contains(row.Item))
            {
                _pressedItems = [row.Item];
            }
        }
    }

    private void OnFileMoved(object? sender, PointerEventArgs e)
    {
        if (_pressed == null)
        {
            return;
        }

        if (!e.GetCurrentPoint(FileGrid).Properties.IsLeftButtonPressed)
        {
            _pressed = null;
            return;
        }

        Point way = e.GetPosition(FileGrid) - _pressedAt;
        if (Math.Abs(way.X) >= DragDistance || Math.Abs(way.Y) >= DragDistance)
        {
            PointerPressedEventArgs pressed = _pressed;
            _pressed = null;
            DragStarted?.Invoke(pressed, _pressedItems);
        }
    }

    // ---------------------------------------------------------------------------------------
    // the chosen file
    // ---------------------------------------------------------------------------------------

    private async Task ReadFileAsync(DiskFileRow? row)
    {
        int request = ++_fileRequest;
        ShowFile(row);
        if (row == null || row.Item.IsFolder || row.Item.WhyNot != null)
        {
            return;
        }

        DiskContent content;
        try
        {
            content = await Task.Run(() => _disk.Read(row.Item.Path));
        }
        catch (Exception error) when (error is IOException or InvalidDataException || error is ObjectDisposedException && _closed)
        {
            if (request == _fileRequest)
            {
                FileNote.Text = "This file cannot be read. " + error.Message;
            }

            return;
        }

        if (request != _fileRequest)
        {
            return;
        }

        _content = content;
        if (content.WasScrambled)
        {
            FileNote.Text += ". Scrambled by the Saddam virus; shown as it was before";
        }

        if (content.Damage.Length > 0)
        {
            FileNote.Text += ". Not the file it once was: " + DiskReport.Visible(content.Damage);
        }

        ShowContent();
    }

    // The heading; the content follows when it is read.
    private void ShowFile(DiskFileRow? row)
    {
        _content = null;
        string? virus = row == null || row.Item.IsFolder ? null : VirusOf(row.Item.Path);
        Virus = virus == null ? null : VirusPages.OfFile(virus);
        ReadAbout.IsVisible = Virus != null;
        ReadAbout.Content = Virus is { IsOwnPage: false } ? "Look up " + Virus.Virus + " in the virus index" : "Read about " + Virus?.Virus;
        ToolTip.SetTip(ReadAbout, "Opens " + Virus?.Address + " in the web browser");
        FileHeading.Text = row != null ? row.Name : Summary();
        FileNote.Text = row == null ? string.Empty
            : row.Item.WhyNot != null ? "This cannot be opened: " + row.Item.WhyNot
            : row.Item.IsFolder ? "Folder"
            : row.SizeText + (row.Item.Size == 1 ? " byte" : " bytes");
        ShowContent();
    }

    private string Summary()
    {
        int selected = FileGrid.SelectedItems.Count;
        int folders = 0;
        long bytes = 0;
        List<DiskItem> items = selected > 1 ? SelectedItems() : [.. _folder.Items];
        for (int i = 0; i < items.Count; i++)
        {
            folders += items[i].IsFolder ? 1 : 0;
            bytes += items[i].Size;
        }

        int files = items.Count - folders;
        return (selected > 1 ? "Selected: " : string.Empty)
            + (folders == 0 ? string.Empty : folders.ToString("N0", CultureInfo.InvariantCulture) + (folders == 1 ? " folder, " : " folders, "))
            + files.ToString("N0", CultureInfo.InvariantCulture) + (files == 1 ? " file, " : " files, ")
            + bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes";
    }

    private void ShowContent()
    {
        byte[] bytes = _content?.Bytes ?? [];
        IsHex = _hexPicked ?? !FileText.LooksLikeText(bytes);
        ShownLines = IsHex ? FileText.HexLines(bytes) : FileText.Lines(bytes);
        if (!IsHex && bytes.Length > FileText.MostText)
        {
            List<string> withNote = [.. ShownLines];
            withNote.Add("--- The rest is not shown as text. Hex shows the whole file. ---");
            ShownLines = withNote;
        }

        Lines.ItemTemplate = IsHex ? s_hexLine : s_textLine;
        Lines.ItemsSource = ShownLines;
        if (Lines.ItemCount > 0)
        {
            Lines.ScrollIntoView(0);
        }

        ViewChoice.IsVisible = _content != null;
        TextChoice.IsChecked = !IsHex;
        HexChoice.IsChecked = IsHex;
    }

    private static TextBlock Line(string? text)
    {
        TextBlock line = new TextBlock { Text = text, TextWrapping = TextWrapping.NoWrap };
        line.Classes.Add("mono");
        return line;
    }

    // The place in the file is quiet, the bytes are plain and the letters have a colour.
    private static TextBlock HexLine(string? text)
    {
        TextBlock line = Line(null);

        // A line is the place, two spaces, 50 letters for the sixteen bytes, and then the same bytes as letters.
        int bytes = text?.IndexOf("  ", StringComparison.Ordinal) ?? -1;
        int letters = bytes + 52;
        if (bytes < 0 || text!.Length < letters)
        {
            line.Text = text;
            return line;
        }

        line.Inlines!.Add(Part(text.Substring(0, bytes), ThemeKeys.TextMuted));
        line.Inlines.Add(Part(text.Substring(bytes, letters - bytes), ThemeKeys.Text));
        line.Inlines.Add(Part(text.Substring(letters), ThemeKeys.Item(ItemColour.Teal)));
        return line;
    }

    private static Run Part(string text, string colour)
    {
        Run run = new Run(text);
        run[!TextElement.ForegroundProperty] = new DynamicResourceExtension(colour);
        return run;
    }

    // Ctrl+C puts the selected lines on the clipboard.
    private void OnLineKey(object? sender, KeyEventArgs e)
    {
        if (e.Key != Key.C || e.KeyModifiers != KeyModifiers.Control)
        {
            return;
        }

        List<int> chosen = [.. Lines.Selection.SelectedIndexes];
        chosen.Sort();
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < chosen.Count; i++)
        {
            text.Append(ShownLines[chosen[i]]).Append(Environment.NewLine);
        }

        if (text.Length > 0 && TopLevel.GetTopLevel(this)?.Clipboard is IClipboard clipboard)
        {
            _ = clipboard.SetTextAsync(text.ToString());
        }

        e.Handled = true;
    }
}
