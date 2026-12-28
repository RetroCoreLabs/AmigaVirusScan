//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using RetroFrame.Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The main window: the list of disk images with their verdicts, the detail pane, and the repair
/// actions.
/// </summary>
/// <remarks>
/// <para>The window is split over four files:</para>
///  - <c>MainWindow.axaml.cs</c> (this file): the disk list, scanning and repairing.
///  - <c>MainWindow.Commands.cs</c>: the named commands behind every menu item, button and key.
///  - <c>MainWindow.Tabs.cs</c>: the page tabs and the Settings tab.
///  - <c>MainWindow.Mcp.cs</c>: what the MCP server inside the program calls.
/// <para>
/// Reading and writing image files is done on a background thread, so the window stays alive on a
/// big folder. While that runs the window is "busy": a progress bar shows, and the commands that
/// would start a second scan or repair are refused.
/// </para>
/// </remarks>
public partial class MainWindow : Window
{
    /// <summary>
    /// The word on the button that installs Commodore's standard boot block.
    /// </summary>
    internal const string InstallWord = "Install standard boot block";

    /// <summary>
    /// The word on the button that removes the boot code, leaving a disk that does not boot.
    /// </summary>
    internal const string ClearWord = "Remove boot code";

    private const string AppTitle = "AmigaVirusScan";

    private const string BusyText = "The program is busy adding, scanning or repairing disks. Wait until it is done.";

    // The side panel's rows, in the order shown.
    private static readonly DiskFilter[] s_filters =
    [
        DiskFilter.All,
        DiskFilter.NotScanned,
        DiskFilter.Virus,
        DiskFilter.Suspicious,
        DiskFilter.Unknown,
        DiskFilter.Known,
        DiskFilter.Clean,
        DiskFilter.NotBootable,
        DiskFilter.NotChecked,
        DiskFilter.Unreadable,
    ];

    // Every disk that was added, in the order added.
    private readonly List<DiskRow> _rows = new();

    // The rows the list shows now: _rows through the side panel's filter.
    private readonly ObservableCollection<DiskRow> _shown = new();

    private readonly BootBlockScanner _bootScanner = new();

    // The Amiga virus library, started at the first scan that needs it. Used by one background job at a
    // time: _busy keeps a second one from starting.
    private IVirusLibrary? _library;

    private DiskFilter _filter = DiskFilter.All;

    // True while the list is being refilled. Refilling sets the selection, and a selection of the
    // row that was already picked is not a new pick: without this guard the selection handler
    // would run for every refill.
    private bool _filling;

    private bool _busy;

    /// <summary>
    /// Initializes a new instance of the <see cref="MainWindow"/> class.
    /// </summary>
    public MainWindow()
    {
        InitializeComponent();

        VersionText.Text = "v" + BuildIdentity.Version;
        DiskGrid.ItemsSource = _shown;
        DiskGrid.SelectionChanged += OnDiskSelected;

        SetUpTabs();
        SetUpCommands();

        // Off again when the window closes: the settings object outlives it.
        UiSettings.ThemeNotSaved += OnThemeNotSaved;
        Closed += (_, _) => UiSettings.ThemeNotSaved -= OnThemeNotSaved;

        // Files and folders dropped anywhere on the window are added to the list.
        DragDrop.SetAllowDrop(this, true);
        DragDrop.AddDragOverHandler(this, OnDragOver);
        DragDrop.AddDropHandler(this, OnDrop);

        Refresh();
    }

    /// <summary>
    /// Gets a value indicating whether disks are being added, scanned or repaired.
    /// </summary>
    internal bool IsBusy => _busy;

    /// <summary>
    /// Sets a virus library to use instead of the downloaded one. For the tests.
    /// </summary>
    internal IVirusLibrary? LibraryForTests
    {
        set => _library = value;
    }

    /// <summary>
    /// Gets every disk in the list, whatever the side panel shows.
    /// </summary>
    internal IReadOnlyList<DiskRow> Rows => _rows;

    /// <summary>
    /// Gets the disks the list shows now.
    /// </summary>
    internal IReadOnlyList<DiskRow> ShownRows => _shown;

    /// <summary>
    /// Gets the selected disk, or null.
    /// </summary>
    internal DiskRow? SelectedRow => _showTree ? SelectedNode?.Disk : DiskGrid.SelectedItem as DiskRow;

    /// <summary>
    /// Builds the text of the About section: one fact per line.
    /// </summary>
    /// <returns>
    /// The text.
    /// </returns>
    internal static string AboutText()
    {
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();
        string built = BuildIdentity.Built.Length == 0 ? string.Empty : "Built " + BuildIdentity.Built + "\n";
        return AppTitle + "\n"
            + "Finds viruses in Amiga floppy and hard disk images, and removes them from the boot block of floppies.\n"
            + "Version " + BuildIdentity.Version + "\n"
            + built
            + "Knows " + database.EntryCount.ToString("N0", CultureInfo.InvariantCulture) + " boot blocks, "
            + database.VirusCount.ToString("N0", CultureInfo.InvariantCulture) + " of them viruses.\n"
            + "The list of known boot blocks is the database of Amiga Bootblock Reader 6.0 by Jason and Jordan Smith.\n"
            + "https://github.com/jasonthesmith79/AmigaBootBlockReader\n"
            + "Files are checked by xvs.library, by Georg Wittmann, Alex van Niel and Jan Erik Olausen. It is downloaded from Aminet and is not part of this program.\n"
            + XvsPackage.Page + "\n"
            + "Copyright (c) 1985-2026 Ronny Hansen, RetroCore Labs. MIT licence.";
    }

    /// <summary>
    /// Shows the state of the MCP server in the bottom row.
    /// </summary>
    /// <param name="text">
    /// The short text, for example <c>MCP 127.0.0.1:5723</c>.
    /// </param>
    /// <param name="problem">
    /// Why the server is off, for the error strip; null when it runs.
    /// </param>
    internal void ShowMcp(string text, string? problem)
    {
        McpText.Text = text;
        ToolTip.SetTip(McpText, problem ?? "Other programs can drive this window through the MCP server at http://" + text.Substring(4) + "/mcp");
        if (problem != null)
        {
            SetError(problem);
        }
    }

    /// <summary>
    /// Adds the files and folders named on the command line, without scanning them. Names that do not exist are reported.
    /// </summary>
    /// <param name="args">
    /// The command-line arguments.
    /// </param>
    internal void AddFromCommandLine(string[] args)
    {
        List<string> targets = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            if (string.IsNullOrWhiteSpace(args[i]))
            {
                continue;
            }

            string full = Path.GetFullPath(args[i]);
            if (File.Exists(full) || Directory.Exists(full))
            {
                targets.Add(full);
            }
            else
            {
                SetError("Not found: " + args[i]);
            }
        }

        if (targets.Count > 0)
        {
            StartAdd(targets);
        }
    }

    /// <summary>
    /// Puts files, and the image files of folders, in the list. Nothing is scanned: that starts
    /// only when it is asked for (<c>ui.scan.start</c>).
    /// </summary>
    /// <param name="targets">
    /// Full paths of files and folders that exist.
    /// </param>
    internal void StartAdd(List<string> targets) => Run(() => AddAsync(targets));

    // ---------------------------------------------------------------------------------------
    // the list
    // ---------------------------------------------------------------------------------------

    // Brings everything on screen in line with _rows and _filter: the list, the side panel's
    // counts, the title, the hint over an empty list.
    private void Refresh()
    {
        int[] counts = new int[s_filters.Length];
        counts[(int)DiskFilter.All] = _rows.Count;
        int needRepair = 0;
        int notScanned = 0;
        int withInfectedFiles = 0;
        for (int i = 0; i < _rows.Count; i++)
        {
            if (!_rows[i].IsScanned)
            {
                notScanned++;
            }

            if (_rows[i].HasInfectedFiles)
            {
                withInfectedFiles++;
            }

            counts[(int)_rows[i].Group]++;
            if (_rows[i].NeedsRepair)
            {
                needRepair++;
            }
        }

        // The list, keeping the selected disk selected when it is still shown.
        string? selectedPath = SelectedRow?.Path;
        DiskRow? again = null;
        _filling = true;
        _shown.Clear();
        for (int i = 0; i < _rows.Count; i++)
        {
            DiskRow row = _rows[i];
            if (_filter != DiskFilter.All && row.Group != _filter)
            {
                continue;
            }

            _shown.Add(row);
            if (selectedPath != null && string.Equals(row.Path, selectedPath, StringComparison.OrdinalIgnoreCase))
            {
                again = row;
            }
        }

        if (again == null && _shown.Count > 0)
        {
            again = _shown[0];
        }

        DiskGrid.SelectedItem = again;
        _filling = false;
        DiskGrid.IsVisible = !_showTree;
        DirectoryTree.IsVisible = _showTree;
        if (_showTree)
        {
            RefreshTree();
        }
        else
        {
            ShowDetail(again);
        }

        // The side panel: one row per verdict with its count. The menu reads its rows when it is
        // given new ones, so a new panel is built each time.
        StackPanel navRows = new StackPanel { Spacing = 2 };
        navRows.Children.Add(new SideNavGroup { Text = "Disks", Picture = "\U0001F4BE" });
        for (int i = 0; i < s_filters.Length; i++)
        {
            DiskFilter filter = s_filters[i];
            int count = counts[(int)filter];
            SideNavItem item = new SideNavItem
            {
                // The count is part of the text; an empty group shows none, so the groups that do
                // hold disks stand out.
                Text = count == 0 ? FilterName(filter) : FilterName(filter) + " (" + count.ToString("N0", CultureInfo.InvariantCulture) + ")",
                Key = filter.ToString(),
                Icon = FilterIcon(filter),
                Indent = 1,
                IsSelected = !_showTree && filter == _filter,
                Status = FilterStatus(filter, count),
                Command = _commands["ui.filter.set"],
                CommandParameter = filter.ToString(),
            };
            navRows.Children.Add(item);
            if (filter == DiskFilter.All)
            {
                navRows.Children.Add(new SideNavItem
                {
                    Text = "Directory",
                    Key = DirectoryKey,
                    Icon = LineIcons.Volumes,
                    Indent = 1,
                    IsSelected = _showTree,
                    Command = _commands["ui.directory.show"],
                });
            }
        }

        Side.Rows = navRows;
        Frame.SelectedNavKey = _showTree ? DirectoryKey : _filter.ToString();

        // Title row and window title say what is being worked on.
        if (_rows.Count == 0)
        {
            SubjectName.Text = "No disk images";
            Title = AppTitle;
        }
        else
        {
            string disks = Count(_rows.Count, "disk image", "disk images");

            // "None need repair" is only true when every disk has been looked at.
            string repairs = needRepair > 0 ? ", " + Count(needRepair, "needs repair", "need repair")
                : notScanned == 0 && withInfectedFiles == 0 ? ", none need repair" : string.Empty;
            if (withInfectedFiles > 0)
            {
                repairs += ", " + withInfectedFiles.ToString("N0", CultureInfo.InvariantCulture) + " with infected files";
            }

            SubjectName.Text = disks + repairs
                + (notScanned == 0 ? string.Empty : notScanned == _rows.Count ? ", not scanned" : ", " + notScanned.ToString("N0", CultureInfo.InvariantCulture) + " not scanned");
            Title = AppTitle + " - " + disks;
        }

        // Hiding the side panel must never hide a warning: this text stays in the bottom row.
        string? warning = needRepair == 0 ? null : Count(needRepair, "disk needs repair", "disks need repair");
        if (withInfectedFiles > 0)
        {
            warning = (warning == null ? string.Empty : warning + ", ") + Count(withInfectedFiles, "disk has infected files", "disks have infected files");
        }

        Frame.SidePanelSummary = warning;

        // The coloured button is the next thing to do: scan while there are new disks, then repair.
        ScanButton.Classes.Set("accent", notScanned > 0);
        RepairButton.Classes.Set("accent", notScanned == 0);
        EmptyHint.IsVisible = _rows.Count == 0;
        if (_rows.Count > 0 && _shown.Count == 0)
        {
            DetailHeading.Text = "No disk in the list is in the group \"" + FilterName(_filter) + "\"";
        }
    }

    private static string Count(int number, string one, string many)
        => number.ToString("N0", CultureInfo.InvariantCulture) + " " + (number == 1 ? one : many);

    private static string FilterName(DiskFilter filter) => filter switch
    {
        DiskFilter.All => "All disks",
        DiskFilter.NotScanned => "Not scanned",
        DiskFilter.Virus => "Viruses",
        DiskFilter.Suspicious => "Suspicious",
        DiskFilter.Unknown => "Unknown boot code",
        DiskFilter.Known => "Known harmless",
        DiskFilter.Clean => "Clean",
        DiskFilter.NotBootable => "Not bootable",
        DiskFilter.NotChecked => "Files not checked",
        _ => "Could not be read",
    };

    private static string FilterIcon(DiskFilter filter) => filter switch
    {
        DiskFilter.All => LineIcons.DiskPack,
        DiskFilter.NotScanned => LineIcons.Folder,
        DiskFilter.Virus => LineIcons.ErrorSign,
        DiskFilter.Suspicious => LineIcons.WarningSign,
        DiskFilter.Unknown => LineIcons.InfoSign,
        DiskFilter.Known => LineIcons.Page,
        DiskFilter.Clean => LineIcons.Check,
        DiskFilter.NotBootable => LineIcons.Drive,
        DiskFilter.NotChecked => LineIcons.WarningSign,
        _ => LineIcons.Close,
    };

    // The dot beside a side-panel row: red when there are viruses or unreadable files, amber when
    // there is suspicious boot code, none otherwise.
    private static ItemStatus FilterStatus(DiskFilter filter, int count)
    {
        if (count == 0)
        {
            return ItemStatus.None;
        }

        return filter switch
        {
            DiskFilter.Virus => ItemStatus.Fault,
            DiskFilter.Unreadable => ItemStatus.Fault,
            DiskFilter.Suspicious => ItemStatus.Warning,
            DiskFilter.NotChecked => ItemStatus.Warning,
            _ => ItemStatus.None,
        };
    }

    private void OnDiskSelected(object? sender, SelectionChangedEventArgs e)
    {
        if (_filling)
        {
            return;
        }

        ShowDetail(SelectedRow);
    }

    private void ShowDetail(DiskRow? row)
    {
        if (row == null)
        {
            DetailHeading.Text = "Select a disk to see what was found on it";
            DetailText.Text = string.Empty;
            return;
        }

        DetailHeading.Text = row.FileName + " - " + row.VerdictWord + (row.IsScanned ? ": " + row.Found : string.Empty);
        DetailText.Text = row.Report();
    }

    private void SetFilter(DiskFilter filter)
    {
        DiskRow? selected = SelectedRow;
        bool fromTree = _showTree;
        _showTree = false;
        _filter = filter;
        Refresh();
        if (fromTree && selected != null && _shown.Contains(selected))
        {
            // The disk that was selected in the tree stays selected in the list.
            SelectRow(selected);
        }
    }

    private DiskRow? FindRow(string pathOrName)
    {
        for (int i = 0; i < _rows.Count; i++)
        {
            if (string.Equals(_rows[i].Path, pathOrName, StringComparison.OrdinalIgnoreCase))
            {
                return _rows[i];
            }
        }

        // Not a full path: the file name alone will do when only one disk has it.
        DiskRow? found = null;
        for (int i = 0; i < _rows.Count; i++)
        {
            if (string.Equals(_rows[i].FileName, pathOrName, StringComparison.OrdinalIgnoreCase))
            {
                if (found != null)
                {
                    throw new ArgumentException("More than one disk in the list is called " + pathOrName + ". Give the full path.");
                }

                found = _rows[i];
            }
        }

        return found;
    }

    private void SelectRow(DiskRow row)
    {
        if (_showTree)
        {
            SelectNode(NodeAt(row.Path));
            return;
        }

        if (!_shown.Contains(row))
        {
            // The side panel's filter hides it: show all disks.
            _filter = DiskFilter.All;
            Refresh();
        }

        DiskGrid.SelectedItem = row;
        DiskGrid.ScrollIntoView(row, null);
    }

    // Puts new results into _rows: a file already in the list is replaced where it is, a new one
    // is added at the end.
    private void Merge(List<DiskRow> scanned)
    {
        for (int i = 0; i < scanned.Count; i++)
        {
            DiskRow row = scanned[i];
            int at = -1;
            for (int r = 0; r < _rows.Count; r++)
            {
                if (string.Equals(_rows[r].Path, row.Path, StringComparison.OrdinalIgnoreCase))
                {
                    at = r;
                    break;
                }
            }

            if (at >= 0)
            {
                _rows[at] = row;
            }
            else
            {
                _rows.Add(row);
            }
        }
    }

    private void RemoveSelected()
    {
        if (_showTree)
        {
            RemoveNode();
            return;
        }

        DiskRow? row = SelectedRow;
        if (row == null)
        {
            return;
        }

        // Only the line in the list goes; the file is not touched.
        _rows.Remove(row);
        ForgetEmptyFolders();
        Refresh();
        Frame.StatusText = "Removed " + row.FileName + " from the list. The file is not changed.";
    }

    private void ClearList()
    {
        _rows.Clear();
        _added.Clear();
        Refresh();
        Frame.StatusText = "Ready";
    }

    // ---------------------------------------------------------------------------------------
    // busy, errors
    // ---------------------------------------------------------------------------------------

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BusyBar.IsVisible = busy;
        for (int i = 0; i < ToolButtons.Children.Count; i++)
        {
            if (ToolButtons.Children[i] is Button button)
            {
                button.IsEnabled = !busy;
            }
        }
    }

    private void OnThemeNotSaved(string message) => Frame.ErrorMessage = message;

    // An error goes in the red strip at the top and stays until dismissed; the bottom row is for
    // normal status only.
    private void SetError(string message)
    {
        Frame.ErrorMessage = message;
        Frame.StatusText = "Ready";
    }

    // Runs a piece of work that goes on after this call returns (it waits for a background scan,
    // a question or a file picker). A file or repair error ends in the error strip. Any other
    // exception is a fault in the program and is not caught here.
    private async void Run(Func<Task> work)
    {
        try
        {
            await work();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or RepairException or AdfFormatException or VirusLibraryException)
        {
            SetError(ex.Message);
        }
    }

    // ---------------------------------------------------------------------------------------
    // scanning
    // ---------------------------------------------------------------------------------------

    // Lists the files; does not open any of them. A file that is in the list already keeps its line
    // and its verdict.
    private async Task AddAsync(List<string> targets)
    {
        if (_busy)
        {
            SetError(BusyText);
            return;
        }

        bool recursive = UiSettings.Instance.IncludeSubFolders;
        SetBusy(true);
        Frame.StatusText = "Looking for disk images...";
        try
        {
            List<string> notRead = new List<string>();
            List<string> files = await Task.Run(() => FindFiles(targets, recursive, notRead));
            RememberFolders(targets, files);
            HashSet<string> listed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < _rows.Count; i++)
            {
                listed.Add(_rows[i].Path);
            }

            int added = 0;
            for (int i = 0; i < files.Count; i++)
            {
                if (listed.Add(files[i]))
                {
                    _rows.Add(new DiskRow(files[i]));
                    added++;
                }
            }

            if (added > 0 && _filter != DiskFilter.NotScanned)
            {
                // The side panel's group could hide the disks that were just added.
                _filter = DiskFilter.All;
            }

            Refresh();
            Frame.StatusText = files.Count == 0
                ? "No disk images found."
                : added == 0
                    ? "Nothing added: already in the list."
                    : "Added " + Count(added, "disk image", "disk images") + ". Press Scan to check " + (added == 1 ? "it." : "them.");
            if (notRead.Count > 0)
            {
                // What was found in the other folders is in the list; the status line still says how many.
                Frame.ErrorMessage = "Not every folder could be read. " + notRead[0]
                    + (notRead.Count == 1 ? string.Empty : " (and " + Count(notRead.Count - 1, "other folder", "other folders") + ")");
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    // Keeps the folders things were added from: they are the top lines of the Directory tree. A file added by itself
    // counts as its folder. A target without any disk image is not kept.
    private void RememberFolders(List<string> targets, List<string> files)
    {
        HashSet<string> named = new HashSet<string>(files, StringComparer.OrdinalIgnoreCase);
        HashSet<string> known = new HashSet<string>(_added, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < targets.Count; i++)
        {
            string folder = named.Contains(targets[i])
                ? Path.GetDirectoryName(targets[i]) ?? targets[i]
                : Path.TrimEndingDirectorySeparator(targets[i]);
            bool used = false;
            for (int f = 0; f < files.Count && !used; f++)
            {
                used = DirectoryNode.IsInside(files[f], folder);
            }

            if (used && known.Add(folder))
            {
                _added.Add(folder);
            }
        }
    }

    // Runs on a background thread: the files as given, and the image files of each folder.
    private static List<string> FindFiles(List<string> targets, bool recursive, List<string> notRead)
    {
        List<string> files = new List<string>();
        for (int i = 0; i < targets.Count; i++)
        {
            if (Directory.Exists(targets[i]))
            {
                ImageFiles.AddFromFolder(targets[i], recursive, files, notRead);
            }
            else
            {
                files.Add(targets[i]);
            }
        }

        return files;
    }

    private async Task ScanAsync(List<string> files)
    {
        if (_busy)
        {
            SetError(BusyText);
            return;
        }

        SetBusy(true);
        Frame.StatusText = "Scanning...";
        try
        {
            bool checkFiles = UiSettings.Instance.CheckFiles;
            string? problem = null;
            List<DiskRow> scanned = await Task.Run(() =>
            {
                problem = checkFiles ? StartLibrary() : null;
                return ScanAll(files, checkFiles);
            });
            if (problem != null)
            {
                SetError(problem);
            }

            Merge(scanned);
            if (_filter == DiskFilter.NotScanned)
            {
                // That group is empty now; show the verdicts.
                _filter = DiskFilter.All;
            }

            Refresh();

            int needRepair = 0;
            int withInfectedFiles = 0;
            for (int i = 0; i < scanned.Count; i++)
            {
                if (scanned[i].NeedsRepair)
                {
                    needRepair++;
                }

                if (scanned[i].HasInfectedFiles)
                {
                    withInfectedFiles++;
                }
            }

            Frame.StatusText = "Scanned " + Count(scanned.Count, "disk image", "disk images") + ": "
                + (withInfectedFiles == 0 ? string.Empty : withInfectedFiles.ToString("N0", CultureInfo.InvariantCulture) + " with infected files, ")
                + (needRepair == 0 ? "no boot block needs repair." : Count(needRepair, "boot block needs repair.", "boot blocks need repair."))
                + (checkFiles && _library == null && problem == null ? " Only boot blocks were checked: the virus library is not downloaded (File menu)." : string.Empty);
        }
        finally
        {
            SetBusy(false);
        }
    }

    // Runs on a background thread. Every file is read and scanned. A file that cannot be read
    // becomes a row that says why: one bad file never stops the rest.
    private List<DiskRow> ScanAll(List<string> files, bool checkFiles)
    {
        DiskScanner scanner = new DiskScanner(checkFiles ? _library : null, checkFiles, _bootScanner);
        List<DiskRow> rows = new List<DiskRow>(files.Count);
        Dictionary<string, bool> reachable = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < files.Count; i++)
        {
            // Asked once for each folder: a network share that is gone can take many seconds to say so, for every file.
            string folder = Path.GetDirectoryName(files[i]) ?? string.Empty;
            string root = Path.GetPathRoot(folder) ?? folder;
            if (!reachable.TryGetValue(root, out bool there))
            {
                there = Directory.Exists(root);
                reachable.Add(root, there);
            }

            if (!there)
            {
                rows.Add(new DiskRow(files[i], "Not connected: " + root + " cannot be reached."));
                continue;
            }

            string progress = "Scanning " + (i + 1).ToString(CultureInfo.InvariantCulture) + " of "
                + files.Count.ToString(CultureInfo.InvariantCulture) + ": " + Path.GetFileName(files[i]);
            ShowProgress(progress);

            // A hard disk holds thousands of files; ten lines a second is what a person can see.
            long last = Environment.TickCount64;
            rows.Add(ScanOne(scanner, files[i], (file, number) =>
            {
                long now = Environment.TickCount64;
                if (now - last >= 100)
                {
                    last = now;
                    ShowProgress(progress + " - file " + number.ToString("N0", CultureInfo.InvariantCulture) + " " + file);
                }
            }));
        }

        return rows;
    }

    // Called on the background thread.
    private void ShowProgress(string text) => Dispatcher.Post(() =>
    {
        if (_busy)
        {
            Frame.StatusText = text;
        }
    });

    // Starts the virus library when it is downloaded and not running yet. Runs on a background thread. Gives
    // what is wrong with it, or null; the scan goes on with the boot blocks either way.
    private string? StartLibrary()
    {
        if (_library != null || !XvsPackage.IsIn(AppFiles.LibraryFolder))
        {
            return null;
        }

        try
        {
            _library = XvsPackage.Open(AppFiles.LibraryFolder);
            return null;
        }
        catch (Exception ex) when (ex is VirusLibraryException or IOException or UnauthorizedAccessException)
        {
            return "Files are not checked, only boot blocks. " + ex.Message;
        }
    }

    /// <summary>
    /// At the first start only: asks whether to download the Amiga virus library.
    /// </summary>
    internal void OfferLibrary()
    {
        if (!UiSettings.Instance.AskedForLibrary && !XvsPackage.IsIn(AppFiles.LibraryFolder))
        {
            Run(AskForLibraryAsync);
        }
    }

    // Asks, downloads, and says how it went. The download starts only after a yes.
    private async Task AskForLibraryAsync()
    {
        if (XvsPackage.IsIn(AppFiles.LibraryFolder))
        {
            Frame.StatusText = "The virus library is downloaded already.";
            return;
        }

        bool yes = await Dialogs.ConfirmAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Download the Amiga virus library?",
            Text = "With it, AmigaVirusScan checks every file on floppies and hard disks for viruses. Without it, only the boot block of floppies is checked.\n\n"
                + "The library is xvs.library " + XvsPackage.TestedVersion + ", by Georg Wittmann, Alex van Niel and Jan Erik Olausen: the same one Amiga virus killers use. "
                + "It is free for non-commercial use and is not part of this program. It is downloaded from aminet.net ("
                + (XvsPackage.Size / 1000).ToString(CultureInfo.InvariantCulture) + " KB) and kept unchanged in this program's data folder.\n\n"
                + "It can also be downloaded later: File menu, Download the virus library.",
            Buttons = ["Download"],
            Cancel = "Not now",
        });

        UiSettings.Instance.AskedForLibrary = true;
        UiSettings.Instance.Save();
        if (!yes)
        {
            return;
        }

        if (_busy)
        {
            SetError(BusyText);
            return;
        }

        SetBusy(true);
        Frame.StatusText = "Downloading the virus library from aminet.net...";
        try
        {
            string folder = AppFiles.LibraryFolder;
            string? problem = await Task.Run(async () =>
            {
                await XvsPackage.DownloadAsync(folder);
                return StartLibrary();
            });
            if (problem != null)
            {
                SetError(problem);
                return;
            }

            Frame.StatusText = "The virus library is ready: " + _library!.Version + ". Scan again checks the files of the disks in the list.";
        }
        finally
        {
            SetBusy(false);
            _settingsPage?.ShowLibrary();
        }
    }

    private static DiskRow ScanOne(DiskScanner scanner, string path, FileScanner.Progress? progress)
    {
        try
        {
            return new DiskRow(path, scanner.ScanFile(path, progress));
        }
        catch (Exception ex) when (ex is AdfFormatException or IOException or UnauthorizedAccessException)
        {
            return new DiskRow(path, ex.Message);
        }
    }

    // The Scan button: every disk that was added and not scanned yet.
    private void ScanNew()
    {
        List<string> paths = Paths(onlyNew: true);
        if (paths.Count == 0)
        {
            Frame.StatusText = _rows.Count == 0
                ? "There is nothing to scan. Add files or a folder first."
                : "Every disk in the list is scanned. Scan again reads them all once more.";
            return;
        }

        Run(() => ScanAsync(paths));
    }

    private void ScanAgain()
    {
        List<string> paths = Paths(onlyNew: false);
        if (paths.Count > 0)
        {
            Run(() => ScanAsync(paths));
        }
    }

    private List<string> Paths(bool onlyNew)
    {
        List<string> paths = new List<string>(_rows.Count);
        for (int i = 0; i < _rows.Count; i++)
        {
            if (!onlyNew || !_rows[i].IsScanned)
            {
                paths.Add(_rows[i].Path);
            }
        }

        return paths;
    }

    private async Task PickFilesAsync()
    {
        IReadOnlyList<IStorageFile> picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Add disk images",
            AllowMultiple = true,
            FileTypeFilter =
            [
                new FilePickerFileType("Amiga disk images") { Patterns = ["*.adf", "*.adz", "*.afd", "*.adf.gz", "*.hdf"] },
                FilePickerFileTypes.All,
            ],
            SuggestedStartLocation = await StartFolderAsync(UiSettings.Instance.LastImageFolder),
        });

        List<string> paths = new List<string>(picked.Count);
        for (int i = 0; i < picked.Count; i++)
        {
            string? path = picked[i].TryGetLocalPath();
            if (path != null)
            {
                paths.Add(path);
            }
        }

        if (paths.Count == 0)
        {
            return;
        }

        UiSettings.Instance.LastImageFolder = Path.GetDirectoryName(paths[0]);
        UiSettings.Instance.Save();
        await AddAsync(paths);
    }

    private async Task PickFolderAsync()
    {
        IReadOnlyList<IStorageFolder> picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Add every disk image in a folder",
            AllowMultiple = false,
            SuggestedStartLocation = await StartFolderAsync(UiSettings.Instance.LastImageFolder),
        });

        if (picked.Count == 0)
        {
            return;
        }

        string? path = picked[0].TryGetLocalPath();
        if (path == null)
        {
            return;
        }

        UiSettings.Instance.LastImageFolder = path;
        UiSettings.Instance.Save();
        await AddAsync(new List<string> { path });
    }

    // The folder a picker opens in: where it was last used, when that folder is still there.
    private async Task<IStorageFolder?> StartFolderAsync(string? folder)
    {
        if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
        {
            return null;
        }

        return await StorageProvider.TryGetFolderFromPathAsync(folder);
    }

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        e.DragEffects = e.DataTransfer.Contains(DataFormat.File) && !_busy ? DragDropEffects.Copy : DragDropEffects.None;
    }

    private void OnDrop(object? sender, DragEventArgs e)
    {
        IStorageItem[]? items = e.DataTransfer.TryGetFiles();
        if (items == null || _busy)
        {
            return;
        }

        List<string> paths = new List<string>(items.Length);
        for (int i = 0; i < items.Length; i++)
        {
            string? path = items[i].TryGetLocalPath();
            if (path != null)
            {
                paths.Add(path);
            }
        }

        if (paths.Count > 0)
        {
            StartAdd(paths);
        }
    }

    // ---------------------------------------------------------------------------------------
    // repairing
    // ---------------------------------------------------------------------------------------

    // "Repair this disk": asks which of the two repairs to do (that question is also the
    // confirmation), then does it.
    private async Task RepairSelectedAsync()
    {
        DiskRow? row = SelectedRow;
        if (row == null)
        {
            SetError("Select a disk in the list first.");
            return;
        }

        if (!CanBeRepaired(row, out string whyNot))
        {
            SetError(whyNot);
            return;
        }

        bool backup = UiSettings.Instance.KeepBackup;
        string text = "Found: " + row.VerdictWord + ", " + row.Found + ".\n\n"
            + InstallWord + ": the disk gets Commodore's standard boot block and starts AmigaDOS as a normal disk does.\n"
            + ClearWord + ": the boot code is removed and the disk no longer starts by itself; its files stay readable.\n\n"
            + "Only the first 1024 bytes of the file are changed. "
            + (backup
                ? "The old boot block is saved beside the image as " + row.FileName + BootBlockRepairer.BackupSuffix + "."
                : "No backup is kept (switched off in Settings): the old boot block cannot be brought back.");
        if (row.Result!.Verdict == ScanVerdict.Clean)
        {
            text = "This disk is clean: it already has Commodore's standard boot block. There is nothing to repair.\n\n" + text;
        }
        else if (!row.NeedsRepair)
        {
            text = "This boot block is NOT known as a virus and does not behave like one. Many games and demos keep their "
                + "own loader in the boot block; replacing it can stop the disk from starting.\n\n" + text;
        }

        string? answer = await Dialogs.AskAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Replace the boot block of " + row.FileName + "?",
            Text = text,
            Buttons = [InstallWord, ClearWord],
            Danger = !backup,
        });
        if (answer == null)
        {
            return;
        }

        RepairOptions options = new RepairOptions
        {
            Action = answer == InstallWord ? RepairAction.InstallStandard : RepairAction.MakeNotBootable,
            Backup = backup,
        };
        await RepairAsync(new List<DiskRow> { row }, options);
    }

    // "Repair all infected disks": every disk with a virus or suspicious boot code gets the
    // standard boot block, after one confirmation that names them.
    private async Task RepairAllAsync()
    {
        List<DiskRow> infected = new List<DiskRow>();
        int compressed = 0;
        int notScanned = 0;
        for (int i = 0; i < _rows.Count; i++)
        {
            DiskRow row = _rows[i];
            if (!row.IsScanned)
            {
                notScanned++;
            }

            if (!row.NeedsRepair)
            {
                continue;
            }

            if (row.Result!.Container == AdfContainer.Gzip)
            {
                compressed++;
            }
            else
            {
                infected.Add(row);
            }
        }

        if (infected.Count == 0)
        {
            Frame.StatusText = compressed > 0
                ? "Nothing to repair here: the infected images are compressed. Unpack them first."
                : notScanned > 0
                    ? "Nothing to repair yet: " + Count(notScanned, "disk is", "disks are") + " not scanned. Press Scan first."
                    : "Nothing to repair: no disk in the list has a virus or suspicious boot code.";
            return;
        }

        bool backup = UiSettings.Instance.KeepBackup;
        List<string> names = new List<string>();
        int named = Math.Min(infected.Count, 15);
        for (int i = 0; i < named; i++)
        {
            names.Add(infected[i].FileName + "  (" + infected[i].Found + ")");
        }

        if (named < infected.Count)
        {
            names.Add("... and " + (infected.Count - named).ToString(CultureInfo.InvariantCulture) + " more");
        }

        string word = "Repair " + Count(infected.Count, "disk", "disks");
        bool yes = await Dialogs.ConfirmAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Replace the boot block of " + Count(infected.Count, "disk", "disks") + "?",
            Text = "Each gets Commodore's standard boot block. Only the first 1024 bytes of each file are changed. "
                + (backup
                    ? "Each old boot block is saved beside its image as <name>" + BootBlockRepairer.BackupSuffix + "."
                    : "No backup is kept (switched off in Settings): the old boot blocks cannot be brought back.")
                + (compressed == 0 ? string.Empty : "\n\n" + Count(compressed, "compressed image is", "compressed images are") + " left alone: unpack first."),
            Items = names,
            Buttons = [word],
            Danger = !backup,
        });
        if (!yes)
        {
            return;
        }

        await RepairAsync(infected, new RepairOptions { Action = RepairAction.InstallStandard, Backup = backup });
    }

    // "Write boot block from file": puts the 1024 bytes of a file (a backup, or the boot block of
    // a clean copy of the same disk) onto the selected disk.
    private async Task WriteFromFileAsync(string? file)
    {
        DiskRow? row = SelectedRow;
        if (row == null)
        {
            SetError("Select a disk in the list first.");
            return;
        }

        if (!CanBeRepaired(row, out string whyNot))
        {
            SetError(whyNot);
            return;
        }

        if (file == null)
        {
            IReadOnlyList<IStorageFile> picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Boot block file to write onto " + row.FileName,
                AllowMultiple = false,
                SuggestedStartLocation = await StartFolderAsync(UiSettings.Instance.LastBootBlockFolder ?? row.Folder),
            });
            if (picked.Count == 0)
            {
                return;
            }

            file = picked[0].TryGetLocalPath();
            if (file == null)
            {
                return;
            }

            UiSettings.Instance.LastBootBlockFolder = Path.GetDirectoryName(file);
            UiSettings.Instance.Save();
        }

        bool backup = UiSettings.Instance.KeepBackup;
        bool yes = await Dialogs.ConfirmAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Write this boot block onto " + row.FileName + "?",
            Text = "From: " + file + "\n\nThe first 1024 bytes of the image are replaced by the first 1024 bytes of that file. "
                + (backup
                    ? "The old boot block is saved beside the image as " + row.FileName + BootBlockRepairer.BackupSuffix + "."
                    : "No backup is kept (switched off in Settings)."),
            Buttons = ["Write boot block"],
            Danger = !backup,
        });
        if (!yes)
        {
            return;
        }

        await RepairAsync(
            new List<DiskRow> { row },
            new RepairOptions { Action = RepairAction.WriteFromFile, BootBlockFile = file, Backup = backup });
    }

    // "Save boot block to file": writes the selected disk's 1024 bytes to a new file.
    private async Task SaveBootBlockAsync(string? file)
    {
        DiskRow? row = SelectedRow;
        if (row?.Result == null)
        {
            SetError(row == null ? "Select a disk in the list first." : !row.IsScanned ? NotScannedYet(row)
                : row.IsHardDisk ? row.FileName + " is a hard disk. Only floppies have a boot block to save." : row.FileName + " could not be read, so there is no boot block to save.");
            return;
        }

        bool mayReplace = false;
        if (file == null)
        {
            IStorageFile? picked = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Save the boot block of " + row.FileName,
                SuggestedFileName = Path.GetFileNameWithoutExtension(row.FileName) + ".bootblock",
                ShowOverwritePrompt = true,
                SuggestedStartLocation = await StartFolderAsync(UiSettings.Instance.LastBootBlockFolder ?? row.Folder),
            });
            file = picked?.TryGetLocalPath();
            if (file == null)
            {
                return;
            }

            // The save window has asked about replacing an existing file.
            mayReplace = true;
            UiSettings.Instance.LastBootBlockFolder = Path.GetDirectoryName(file);
            UiSettings.Instance.Save();
        }

        // A file named by a script is never overwritten: nobody was asked.
        using (FileStream stream = FileOpener.Open(file, mayReplace ? FileMode.Create : FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            stream.Write(row.Result.BootBlockBytes, 0, row.Result.BootBlockBytes.Length);
        }

        Frame.StatusText = "Saved the boot block of " + row.FileName + " as " + file;
    }

    private static string NotScannedYet(DiskRow row) => row.FileName + " is not scanned yet. Press Scan first.";

    private static bool CanBeRepaired(DiskRow row, out string whyNot)
    {
        if (!row.IsScanned)
        {
            whyNot = NotScannedYet(row);
            return false;
        }

        if (row.IsHardDisk)
        {
            whyNot = row.FileName + " is a hard disk. Only the boot block of floppies is repaired; infected files are shown, not repaired.";
            return false;
        }

        if (row.Result == null)
        {
            whyNot = row.FileName + " could not be read, so it cannot be repaired: " + row.Error;
            return false;
        }

        if (row.Result.Container == AdfContainer.Gzip)
        {
            whyNot = row.FileName + " is a compressed image. Unpack it to a plain .adf file first; compressed images are scanned but not changed.";
            return false;
        }

        whyNot = string.Empty;
        return true;
    }

    private async Task RepairAsync(List<DiskRow> rows, RepairOptions options)
    {
        if (_busy)
        {
            SetError(BusyText);
            return;
        }

        SetBusy(true);
        Frame.StatusText = "Repairing...";
        try
        {
            bool checkFiles = UiSettings.Instance.CheckFiles;
            RepairOutcome outcome = await Task.Run(() => RepairAll(rows, options, new DiskScanner(checkFiles ? _library : null, checkFiles, _bootScanner)));
            Merge(outcome.Rows);
            Refresh();

            if (outcome.Failures.Count > 0)
            {
                SetError(outcome.Failures[0]
                    + (outcome.Failures.Count == 1 ? string.Empty : "  (and " + Count(outcome.Failures.Count - 1, "more disk", "more disks") + " failed)"));
            }

            if (outcome.Repaired == 1 && rows.Count == 1 && outcome.Last != null)
            {
                Frame.StatusText = "Repaired " + rows[0].FileName + ". " + outcome.Last.Summary
                    + (outcome.Last.BackupPath == null ? string.Empty : " Old boot block saved as " + Path.GetFileName(outcome.Last.BackupPath) + ".");
            }
            else if (outcome.Repaired > 0)
            {
                Frame.StatusText = "Repaired " + Count(outcome.Repaired, "disk", "disks") + "."
                    + (options.Backup ? " The old boot blocks are saved beside the images." : string.Empty);
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    // Runs on a background thread: repairs each disk and scans it again, so the list shows what
    // is in the file NOW and not what the repair meant to write.
    private static RepairOutcome RepairAll(List<DiskRow> rows, RepairOptions options, DiskScanner scanner)
    {
        RepairOutcome outcome = new RepairOutcome();
        for (int i = 0; i < rows.Count; i++)
        {
            string path = rows[i].Path;
            try
            {
                AdfImage image = AdfImage.Load(path);
                outcome.Last = BootBlockRepairer.Repair(image, options);
                outcome.Repaired++;
            }
            catch (Exception ex) when (ex is RepairException or AdfFormatException or IOException or UnauthorizedAccessException)
            {
                outcome.Failures.Add(rows[i].FileName + " was not repaired: " + ex.Message);
            }

            outcome.Rows.Add(ScanOne(scanner, path, null));
        }

        return outcome;
    }

    // What a run of repairs gave.
    private sealed class RepairOutcome
    {
        public List<DiskRow> Rows { get; } = new();

        public List<string> Failures { get; } = new();

        public int Repaired { get; set; }

        public RepairResult? Last { get; set; }
    }
}
