//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.VisualTree;
using RetroFrame.Avalonia.Controls;
using RetroFrame.Avalonia.Themes;

namespace AmigaVirusScan.Desktop;

// The tabs with the files of a disk image: opening them, copying files to the PC, and dragging files out.
public partial class MainWindow
{
    // The answers to the two questions before copying.
    internal const string CopyAnyway = "Copy anyway";

    internal const string LeaveOut = "Leave out";

    internal const string ReplaceThem = "Replace";

    internal const string KeepThem = "Keep mine";

    internal const string UnscrambleWord = "Unscramble";

    internal const string RenameWord = "Rename";

    internal const string DeleteFilesWord = "Delete";

    private const string DiskTabStart = "disk:";

    // Dragged files are copied to the PC's temporary folder first. More than this takes too long with the button held down.
    private const long MostDragged = 64 * 1024 * 1024;

    // This many changed names are told in the bottom row; more get a list.
    private const int MostNamed = 3;

    // What ui.browse.list and ui.browse.read give at most.
    private const int MostLines = 500;

    private readonly Dictionary<string, DiskPage> _diskPages = new(FilePaths.Comparer);

    // Disks that are being opened, so a second click does not open one twice.
    private readonly HashSet<string> _opening = new(FilePaths.Comparer);

    // The images whose files were renamed or deleted here, each with its fingerprint after that. The image from before the
    // first change is kept; as long as nothing else changes the image, more copies of it would only fill the disk.
    private readonly Dictionary<string, byte[]> _keptFor = new(FilePaths.Comparer);

    // True while files of this window are dragged: they are not meant for this window.
    private bool _draggingOut;

    /// <summary>
    /// Gets the disk tab that is in front; null when another tab is.
    /// </summary>
    internal DiskPage? CurrentDisk
        => Tabs.SelectedKey is string key && key.StartsWith(DiskTabStart, StringComparison.Ordinal)
            && _diskPages.TryGetValue(key.Substring(DiskTabStart.Length), out DiskPage? page) ? page : null;

    // Where files are put while they are dragged; one folder for each program that runs.
    private string DragFolder { get; } = Path.Combine(Path.GetTempPath(), "AmigaVirusScan", Guid.NewGuid().ToString("N"));

    private void SetUpDiskTabs()
    {
        DiskGrid.DoubleTapped += (_, e) =>
        {
            if ((e.Source as Visual)?.FindAncestorOfType<DataGridRow>(includeSelf: true) != null)
            {
                RunCommand("ui.disk.open");
            }
        };
        DiskGrid.AddHandler(KeyDownEvent, OnEnterOpens, RoutingStrategies.Tunnel);
        DirectoryTree.AddHandler(KeyDownEvent, OnEnterOpens, RoutingStrategies.Tunnel);
        DirectoryTree.AddHandler(DoubleTappedEvent, OnTreeDoubleTapped, RoutingStrategies.Tunnel);
        Closed += (_, _) =>
        {
            CloseAllDisks();
            RemoveDragged();
        };

        AddCommand(
            "ui.disk.open",
            "Opens a disk of the list in a tab of its own that lists its folders and files. Without a disk it opens the selected one; with a file or folder selected in the Directory tree, at that place. The image is only read. ui_state says in openDisk when it is there.",
            ["disk?"],
            v =>
            {
                OpenDisk(v[0]);
                return null;
            });
        AddCommand("ui.browse.folder", "Shows a folder on the disk tab in front, by its path on the Amiga disk, for example /C.", ["path"], v =>
        {
            DiskPage page = DiskInFront();
            Run(() => page.ShowFolderAsync(v[0]!));
            return null;
        });
        AddCommand("ui.browse.select", "Selects a file or folder on the disk tab in front, by its path on the Amiga disk, for example /C/Dir. A file is shown below the list.", ["path"], v =>
        {
            DiskPage page = DiskInFront();
            string path = v[0]!.TrimEnd('/');
            int slash = path.LastIndexOf('/');
            Run(() => page.ShowFolderAsync(slash <= 0 ? "/" : path.Substring(0, slash), path.Substring(slash + 1)));
            return null;
        });
        AddCommand("ui.browse.up", "Goes to the folder above on the disk tab in front.", () =>
        {
            DiskPage page = DiskInFront();
            Run(page.ShowParentAsync);
        });
        AddCommand("ui.browse.view", "Shows files on the disk tab in front as text or hex.", ["view"], v =>
        {
            DiskInFront().SetView(v[0]!.ToUpperInvariant() switch
            {
                "HEX" => true,
                "TEXT" => false,
                _ => throw new ArgumentException("The view is text or hex."),
            });
            return null;
        });
        AddCommand("ui.browse.list", "Lists the folder that is shown on the disk tab in front: kind, path, size, date, protection letters, what the scan found, and comment.", [], _ => ListFolder(DiskInFront()));
        AddCommand(
            "ui.browse.read",
            "Gives the selected file as it is shown on the disk tab in front, as text or hex: at most 500 lines, from the line given (the first is 1).",
            ["line?"],
            v => ReadLines(DiskInFront(), v[0]));
        AddCommand(
            "ui.browse.copy",
            "Copies the selected files and folders of the disk tab in front to a folder on this PC. Without a folder it opens the folder picker. It asks before it replaces a file and before it copies one with a virus in it.",
            ["folder?"],
            v => StartCopy(v[0], whole: false));
        AddCommand(
            "ui.browse.copyall",
            "Copies everything on the disk tab in front to a new folder, named after the image, in a folder on this PC. Without a folder it opens the folder picker. It asks the same questions as ui.browse.copy.",
            ["folder?"],
            v => StartCopy(v[0], whole: true));
        AddCommand(
            "ui.browse.unscramble",
            "Asks, then unscrambles the selected files of the disk tab in front that the Saddam virus scrambled, on the disk itself. Only floppies. The image as it was is kept beside the new one.",
            () => Run(() => UnscrambleAsync(DiskInFront())),
            whenIdle: true);
        AddCommand(
            "ui.browse.rename",
            "Asks for a new name for the selected file of the disk tab in front, and gives it that name on the disk image. With a name, the question starts with it. The image as it was before the first change is kept beside it.",
            ["name?"],
            v =>
            {
                DiskPage page = DiskInFront();
                Run(() => RenameFileAsync(page, v[0]));
                return null;
            },
            whenIdle: true);
        AddCommand(
            "ui.browse.delete",
            "Asks, then deletes the selected files of the disk tab in front from the disk image. Folders stay. The image as it was before the first change is kept beside it.",
            () => Run(() => DeleteFilesAsync(DiskInFront())),
            whenIdle: true);
        AddCommand("ui.browse.stop", "Stops the copying of the disk tab in front after the file that is being copied.", () => DiskInFront().StopCopy());
    }

    private DiskPage DiskInFront() => CurrentDisk ?? throw new ArgumentException("No disk tab is in front. Open one with ui_disk_open.");

    // ---------------------------------------------------------------------------------------
    // opening and closing
    // ---------------------------------------------------------------------------------------

    private void OpenDisk(string? disk)
    {
        if (!string.IsNullOrEmpty(disk))
        {
            DiskRow row = FindRow(disk) ?? throw new ArgumentException("There is no disk " + disk + " in the list.");
            Run(() => OpenDiskAsync(row, null, null));
            return;
        }

        // A file or folder of the disk, picked in the Directory tree, is where the tab starts.
        DirectoryNode? node = SelectedNode;
        DiskRow? selected = node?.Disk ?? SelectedRow;
        if (selected == null)
        {
            SetError("Select a disk first.");
            return;
        }

        string inside = node is { IsOnAmigaDisk: true } ? node.Address.Substring(selected.Path.Length) : string.Empty;
        string? holder = HolderOf(selected, inside);
        inside = holder ?? inside;
        if (node?.Kind == DirectoryNodeKind.AmigaFile || holder != null)
        {
            int slash = inside.LastIndexOf('/');
            Run(() => OpenDiskAsync(selected, slash <= 0 ? "/" : inside.Substring(0, slash), inside.Substring(slash + 1)));
        }
        else
        {
            Run(() => OpenDiskAsync(selected, inside.Length == 0 ? null : inside, null));
        }
    }

    // The archive or disk image on the disk that a path leads to or into; null for none. The tab lists the files of the
    // disk itself, so this is the file to show there. The outermost one comes first in the list.
    private static string? HolderOf(DiskRow row, string path)
    {
        IReadOnlyList<ScannedFile> all = row.Disk?.Files?.All ?? [];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i].IsOpened && (path == all[i].Path || path.StartsWith(all[i].Path + "/", StringComparison.Ordinal)))
            {
                return all[i].Path;
            }
        }

        return null;
    }

    // Opens the tab, or shows the one that is open. Without a folder a new tab starts at the top and an open one stays where it is.
    private async Task OpenDiskAsync(DiskRow row, string? folder, string? select)
    {
        string key = DiskTabStart + row.Path;
        if (!_diskPages.TryGetValue(row.Path, out DiskPage? page))
        {
            if (!_opening.Add(row.Path))
            {
                return;
            }

            DiskBrowser disk;
            try
            {
                disk = await Task.Run(() => DiskBrowser.Open(row.Path));
            }
            catch (Exception error) when (error is AdfFormatException or IOException or InvalidDataException or UnauthorizedAccessException)
            {
                SetError(row.FileName + " cannot be opened. " + error.Message);
                return;
            }
            finally
            {
                _opening.Remove(row.Path);
            }

            page = new DiskPage(disk);
            _diskPages.Add(row.Path, page);
            GiveCommands(page);
            page.DragStarted = (pressed, items) => Run(() => DragOutAsync(page, pressed, items));
            Tabs.Open(key, row.FileName, page);
            Tabs.SetIcon(key, new ItemTile { Kind = disk.IsArchive ? ItemKind.ArchiveFile : disk.IsHardDisk ? ItemKind.HardDisk : ItemKind.FloppyDisk });
            Tabs.SetDetail(key, disk.Label.Length == 0 ? row.Folder : DiskReport.Visible(disk.Label));
            page.SetScan(FindRow(row.Path)?.Disk);
            folder ??= "/";
        }

        Tabs.Show(key);
        if (folder != null)
        {
            await page.ShowFolderAsync(folder, select);
        }
    }

    // Every button, choice and menu line of the page runs the command its Tag names.
    private void GiveCommands(DiskPage page)
    {
        Control[] named =
        [
            page.StopButton, page.CopyButton, page.CopyAllButton, page.UpButton, page.TextChoice, page.HexChoice, page.ReadAbout,
        ];
        for (int i = 0; i < named.Length; i++)
        {
            ((Button)named[i]).Command = _commands[(string)named[i].Tag!];
        }

        GiveCommands(page.FileMenu.Items);
    }

    private void CloseDiskTab(string key)
    {
        string path = key.Substring(DiskTabStart.Length);
        if (_diskPages.Remove(path, out DiskPage? page))
        {
            page.CloseDisk();
        }
    }

    private void CloseAllDisks()
    {
        List<DiskPage> pages = [.. _diskPages.Values];
        _diskPages.Clear();
        for (int i = 0; i < pages.Count; i++)
        {
            pages[i].CloseDisk();
        }
    }

    // After a scan: the open tabs show what it found.
    private void RefreshDiskTabs()
    {
        if (_diskPages.Count == 0)
        {
            return;
        }

        for (int i = 0; i < _rows.Count; i++)
        {
            if (_diskPages.TryGetValue(_rows[i].Path, out DiskPage? page))
            {
                page.SetScan(_rows[i].Disk);
            }
        }
    }

    private void OnEnterOpens(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && e.KeyModifiers == KeyModifiers.None && (sender == DiskGrid ? SelectedRow != null : SelectedNode?.Disk != null))
        {
            e.Handled = true;
            RunCommand("ui.disk.open");
        }
    }

    // On a disk, or a file or folder on it. Folders of the PC open and close, as the tree does by itself.
    private void OnTreeDoubleTapped(object? sender, RoutedEventArgs e)
    {
        if ((e.Source as Visual)?.FindAncestorOfType<TreeViewItem>(includeSelf: true)?.DataContext is DirectoryNode { Disk: not null } node && node == SelectedNode)
        {
            e.Handled = true;
            RunCommand("ui.disk.open");
        }
    }

    // ---------------------------------------------------------------------------------------
    // renaming and deleting
    // ---------------------------------------------------------------------------------------

    private async Task RenameFileAsync(DiskPage page, string? newName)
    {
        List<DiskItem> files = page.SelectedFiles();
        if (files.Count != 1)
        {
            SetError("Select one file in the list first. Folders cannot be renamed.");
            return;
        }

        if (ListedRow(page) is not DiskRow row)
        {
            return;
        }

        DiskItem file = files[0];
        string shown = DiskReport.Visible(file.Name);
        string? name = await Dialogs.AskTextAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Rename " + shown + "?",
            Text = KeptText(row),
            Input = newName ?? shown,
            Buttons = [RenameWord],
        });

        // A name with invisible characters is shown with codes for them. Left as it is, it is no new name.
        if (name == null || name == shown)
        {
            return;
        }

        string folder = file.Path.Substring(0, file.Path.LastIndexOf('/') + 1);
        await RepairAsync(new List<RepairJob>
        {
            new RepairJob(row)
            {
                Edit = kept => DiskFileChanger.Rename(row.Path, file.Path, name, kept),
                EditLog = [DiskReport.Visible(file.Path) + ": renamed to " + DiskReport.Visible(name) + "."],
                EditDone = "Renamed " + shown + " to " + DiskReport.Visible(name) + ".",
                Select = folder + name,
            },
        });
    }

    private async Task DeleteFilesAsync(DiskPage page)
    {
        List<DiskItem> files = page.SelectedFiles();
        if (files.Count == 0)
        {
            SetError("Select one or more files in the list first. Folders cannot be deleted.");
            return;
        }

        if (ListedRow(page) is not DiskRow row)
        {
            return;
        }

        List<string> paths = new List<string>(files.Count);
        List<string> lines = new List<string>(files.Count);
        List<string> gone = new List<string>(files.Count);
        int guarded = 0;
        for (int i = 0; i < files.Count; i++)
        {
            // The last of the protection letters is d, for "can be deleted".
            bool isGuarded = files[i].Protection.EndsWith('-');
            guarded += isGuarded ? 1 : 0;
            paths.Add(files[i].Path);
            gone.Add(DiskReport.Visible(files[i].Path) + ": deleted.");
            lines.Add(DiskReport.Visible(files[i].Path) + (isGuarded ? " (protected)" : string.Empty));
        }

        string text = KeptText(row);
        if (guarded > 0)
        {
            text += "\nThe Amiga protects " + (guarded == 1 ? "one of them" : guarded.ToString("N0", CultureInfo.InvariantCulture) + " of them")
                + " against deleting. " + (files.Count == 1 ? "It is" : "They are") + " deleted all the same.";
        }

        if (page.SelectedItems().Count > files.Count)
        {
            text += "\nThe selected folders stay.";
        }

        bool yes = await Dialogs.ConfirmAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Delete " + (files.Count == 1 ? DiskReport.Visible(files[0].Name) : Count(files.Count, "file", "files")) + " from " + row.FileName + "?",
            Text = text,
            Items = AtMost(lines, MostQuestionLines, " more"),
            Buttons = [DeleteFilesWord],
            Danger = true,
        });
        if (yes)
        {
            await RepairAsync(new List<RepairJob>
            {
                new RepairJob(row)
                {
                    Edit = kept => DiskFileChanger.Delete(row.Path, paths, kept),
                    EditLog = gone,
                    EditDone = "Deleted " + (files.Count == 1 ? DiskReport.Visible(files[0].Name) : Count(files.Count, "file", "files")) + " from " + row.FileName + ".",
                },
            });
        }
    }

    // The line of the Disks tab that belongs to a disk tab; null, with the reason on screen, when it was taken off.
    private DiskRow? ListedRow(DiskPage page)
    {
        // Every change of a disk comes through here.
        if (page.Disk.IsArchive)
        {
            SetError("This is an archive. Archives are only read, never changed.");
            return null;
        }

        DiskRow? row = FindRow(page.Disk.Path);
        if (row == null)
        {
            SetError("This disk is not in the list on the Disks tab any more. Add it again first.");
        }

        return row;
    }

    private string KeptText(DiskRow row)
        => _keptFor.ContainsKey(row.Path)
            ? "The image from before your first change is kept already, as <name>" + DiskFileChanger.BackupSuffix + "."
            : "The whole image as it was is kept beside the new one as <name>" + DiskFileChanger.BackupSuffix + ".";

    // ---------------------------------------------------------------------------------------
    // unscrambling
    // ---------------------------------------------------------------------------------------

    private async Task UnscrambleAsync(DiskPage page)
    {
        List<DiskItem> selected = page.SelectedItems();
        List<string> files = new List<string>(selected.Count);
        for (int i = 0; i < selected.Count; i++)
        {
            if (!selected[i].IsFolder)
            {
                files.Add(selected[i].Path);
            }
        }

        if (files.Count == 0)
        {
            SetError("Select one or more files in the list first.");
            return;
        }

        if (ListedRow(page) is not DiskRow row)
        {
            return;
        }

        FileRepairPlan plan;
        SetBusy(true);
        try
        {
            plan = await Task.Run(() => FileRepairer.PlanUnscramble(row.Path, files));
        }
        catch (Exception error) when (IsRepairError(error))
        {
            SetError("Nothing was unscrambled: " + error.Message);
            return;
        }
        finally
        {
            SetBusy(false);
        }

        if (!plan.HasWork(deleteViruses: false))
        {
            SetError(files.Count == 1 ? DiskReport.Visible(files[0]) + " is not scrambled." : "None of the selected files is scrambled.");
            return;
        }

        List<string> lines = new List<string>(plan.UnscrambledFiles.Count);
        for (int i = 0; i < plan.UnscrambledFiles.Count; i++)
        {
            lines.Add(DiskReport.Visible(plan.UnscrambledFiles[i]));
        }

        string text = "The whole image as it was is kept beside the new one as <name>" + FileRepairer.BackupSuffix + ".";
        string? virus = SaddamOn(row);
        if (virus != null)
        {
            text += "\n\nThe Saddam virus is still on this disk, in " + DiskReport.Visible(virus)
                + ". It can scramble files again when the disk is used on an Amiga. \"Repair...\" on the Disks tab takes it off.";
        }

        bool yes = await Dialogs.ConfirmAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = "Unscramble " + (lines.Count == 1 ? lines[0] : Count(lines.Count, "file", "files")) + "?",
            Text = text,
            Items = lines.Count == 1 ? [] : AtMost(lines, MostQuestionLines, " more"),
            Buttons = [UnscrambleWord],
        });
        if (yes)
        {
            await RepairAsync(new List<RepairJob> { new RepairJob(row) { Files = plan } });
        }
    }

    // The file that holds the Saddam virus itself, from the last scan; null when none was found.
    private static string? SaddamOn(DiskRow row)
    {
        IReadOnlyList<ScannedFile> all = row.Disk?.Files?.All ?? [];
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i].State == ScannedFileState.Infected && all[i].Detail.StartsWith("Saddam", StringComparison.Ordinal))
            {
                return all[i].Path;
            }
        }

        return null;
    }

    // ---------------------------------------------------------------------------------------
    // copying to the PC
    // ---------------------------------------------------------------------------------------

    private string? StartCopy(string? folder, bool whole)
    {
        DiskPage page = DiskInFront();
        string? target = string.IsNullOrWhiteSpace(folder) ? null : Path.GetFullPath(folder);
        Run(() => CopyAsync(page, whole, target));
        return null;
    }

    private async Task CopyAsync(DiskPage page, bool whole, string? folder)
    {
        if (page.IsCopying)
        {
            SetError("Files of this disk are being copied already. Wait until that is done, or press Stop.");
            return;
        }

        List<DiskItem> chosen = whole ? [] : page.SelectedItems();
        if (!whole && chosen.Count == 0)
        {
            SetError("Select files or folders in the list first.");
            return;
        }

        folder ??= await PickTargetAsync();
        if (folder == null || page.IsCopying)
        {
            return;
        }

        CancellationToken stop = page.BeginCopy();
        try
        {
            Frame.StatusText = "Looking up what to copy...";
            string target = whole ? Path.Combine(folder, PcFileName.From(Path.GetFileNameWithoutExtension(page.Disk.Path))) : folder;
            DiskCopy copy = await Task.Run(() => DiskCopy.Plan(page.Disk, whole ? page.Disk.List("/") : chosen, target, page.VirusOf, stop));
            bool withInfected = false;
            if (copy.Infected > 0)
            {
                string? answer = await AskAboutInfectedAsync(copy);
                if (answer == null)
                {
                    Frame.StatusText = "Nothing was copied.";
                    return;
                }

                withInfected = answer == CopyAnyway;
            }

            bool replace = false;
            List<string> existing = Existing(copy, withInfected);
            if (existing.Count > 0)
            {
                string? answer = await AskAboutExistingAsync(copy, existing, target);
                if (answer == null)
                {
                    Frame.StatusText = "Nothing was copied.";
                    return;
                }

                replace = answer == ReplaceThem;
            }

            string count = copy.Files.ToString("N0", CultureInfo.InvariantCulture);
            long last = 0;
            CopyResult result = await Task.Run(() => copy.Run(replace, withInfected, (file, number) =>
            {
                long now = Environment.TickCount64;
                if (now - last >= 100)
                {
                    last = now;
                    Dispatcher.Post(() =>
                    {
                        if (page.IsCopying)
                        {
                            Frame.StatusText = "Copying file " + number.ToString("N0", CultureInfo.InvariantCulture) + " of " + count + ": " + DiskReport.Visible(file);
                        }
                    });
                }
            }, stop));
            page.EndCopy();
            await ShowCopiedAsync(result, target);
        }
        finally
        {
            if (page.IsCopying)
            {
                page.EndCopy();
            }
        }
    }

    private Task<string?> AskAboutInfectedAsync(DiskCopy copy)
    {
        List<string> names = new List<string>();
        for (int i = 0; i < copy.Items.Count; i++)
        {
            if (copy.Items[i].Virus is string virus)
            {
                names.Add(DiskReport.Visible(copy.Items[i].Source.Path) + " - " + virus);
            }
        }

        bool one = copy.Infected == 1;
        return Dialogs.AskAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = one ? "Copy the file with a virus in it?" : "Copy the " + copy.Infected.ToString("N0", CultureInfo.InvariantCulture) + " files with a virus in them?",
            Text = "An Amiga virus does nothing on a PC, but it spreads again when the file is put back on an Amiga or in an emulator.",
            Items = names,
            Buttons = copy.Infected == copy.Files ? [CopyAnyway] : [LeaveOut, CopyAnyway],
            Danger = copy.Infected == copy.Files,
        });
    }

    private Task<string?> AskAboutExistingAsync(DiskCopy copy, List<string> existing, string target)
    {
        bool one = existing.Count == 1;
        return Dialogs.AskAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = DialogKind.Question,
            Heading = one ? "Replace the file that is there already?" : "Replace the " + existing.Count.ToString("N0", CultureInfo.InvariantCulture) + " files that are there already?",
            Text = target + " has " + (one ? "a file by this name" : "files by these names") + ". A replaced file cannot be brought back.",
            Items = existing,
            Buttons = existing.Count == copy.Files ? [ReplaceThem] : [KeepThem, ReplaceThem],
            Danger = existing.Count == copy.Files,
        });
    }

    private static List<string> Existing(DiskCopy copy, bool withInfected)
    {
        List<string> names = new List<string>();
        for (int i = 0; i < copy.Items.Count; i++)
        {
            if (copy.Items[i].Exists && (withInfected || copy.Items[i].Virus == null))
            {
                names.Add(copy.Items[i].Target);
            }
        }

        return names;
    }

    // Few changed names or one file that could not be copied fit in the window itself; more get a list of their own.
    private async Task ShowCopiedAsync(CopyResult result, string target)
    {
        List<string> renamed = new List<string>(result.Renamed.Count);
        for (int i = 0; i < result.Renamed.Count; i++)
        {
            renamed.Add(DiskReport.Visible(result.Renamed[i].Source.Name) + " is now " + Path.GetFileName(result.Renamed[i].Target));
        }

        Frame.StatusText = (result.WasStopped ? "Stopped. " : string.Empty)
            + "Copied " + Count(result.Files, "file", "files") + " (" + result.Bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes) to " + target + "."
            + (result.LeftOut == 0 ? string.Empty : " Left out: " + result.LeftOut.ToString("N0", CultureInfo.InvariantCulture) + ".")
            + (renamed.Count == 0 ? string.Empty
                : " Names changed because Windows does not take them: " + (renamed.Count <= MostNamed ? string.Join(", ", renamed) : renamed.Count.ToString("N0", CultureInfo.InvariantCulture)) + ".")
            + (result.Scrambled == 0 ? string.Empty : " Scrambled by the Saddam virus, copied as before: " + result.Scrambled.ToString("N0", CultureInfo.InvariantCulture) + ".");
        if (result.Problems.Count > 0)
        {
            Frame.ErrorMessage = Count(result.Problems.Count, "file or folder", "files or folders") + " could not be copied. " + DiskReport.Visible(result.Problems[0])
                + (result.Problems.Count == 1 ? string.Empty : " (and " + (result.Problems.Count - 1).ToString("N0", CultureInfo.InvariantCulture) + " more)");
        }
        else if (result.Damaged.Count > 0)
        {
            Frame.ErrorMessage = Count(result.Damaged.Count, "copied file is", "copied files are") + " damaged. " + DiskReport.Visible(result.Damaged[0])
                + (result.Damaged.Count == 1 ? string.Empty : " (and " + (result.Damaged.Count - 1).ToString("N0", CultureInfo.InvariantCulture) + " more)");
        }

        if (result.Problems.Count + result.Damaged.Count <= 1 && renamed.Count <= MostNamed)
        {
            return;
        }

        List<string> lines = new List<string>();
        for (int i = 0; i < result.Problems.Count; i++)
        {
            lines.Add("Not copied: " + DiskReport.Visible(result.Problems[i]));
        }

        for (int i = 0; i < result.Damaged.Count; i++)
        {
            lines.Add("Copied, but damaged: " + DiskReport.Visible(result.Damaged[i]));
        }

        for (int i = 0; i < renamed.Count; i++)
        {
            lines.Add("Name changed: " + renamed[i]);
        }

        await Dialogs.AskAsync(this, new DialogRequest
        {
            AppName = AppTitle,
            Kind = result.Problems.Count > 0 ? DialogKind.Error : DialogKind.Information,
            Heading = "Copied " + Count(result.Files, "file", "files") + ", with remarks",
            Text = "The files are in " + target + ".",
            Items = lines,
            Cancel = "Close",
        });
    }

    private async Task<string?> PickTargetAsync()
    {
        IReadOnlyList<IStorageFolder> picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Copy to which folder?",
            AllowMultiple = false,
            SuggestedStartLocation = await StartFolderAsync(UiSettings.Instance.LastCopyFolder),
        });
        string? path = picked.Count == 0 ? null : picked[0].TryGetLocalPath();
        if (path != null)
        {
            UiSettings.Instance.LastCopyFolder = path;
            UiSettings.Instance.Save();
        }

        return path;
    }

    // ---------------------------------------------------------------------------------------
    // dragging out
    // ---------------------------------------------------------------------------------------

    // Windows wants files that exist, so they are copied to the temporary folder first and dragged from there.
    private async Task DragOutAsync(DiskPage page, PointerPressedEventArgs pressed, IReadOnlyList<DiskItem> items)
    {
        if (_draggingOut || page.IsCopying)
        {
            return;
        }

        _draggingOut = true;
        try
        {
            List<string>? paths = await PrepareDragAsync(page, items);
            if (paths == null)
            {
                return;
            }

            DataTransfer data = new DataTransfer();
            for (int i = 0; i < paths.Count; i++)
            {
                IStorageItem? item = Directory.Exists(paths[i])
                    ? await StorageProvider.TryGetFolderFromPathAsync(paths[i])
                    : await StorageProvider.TryGetFileFromPathAsync(paths[i]);
                if (item != null)
                {
                    data.Add(DataTransferItem.CreateFile(item));
                }
            }

            DragDropEffects done = await DragDrop.DoDragDropAsync(pressed, data, DragDropEffects.Copy);
            Frame.StatusText = done == DragDropEffects.None ? "Nothing was copied." : "Copied " + Count(items.Count, "file or folder", "files or folders") + " by dragging.";
        }
        finally
        {
            _draggingOut = false;
        }
    }

    /// <summary>
    /// Copies what is dragged to the temporary folder.
    /// </summary>
    /// <param name="page">
    /// The disk tab.
    /// </param>
    /// <param name="items">
    /// What is dragged.
    /// </param>
    /// <returns>
    /// The files and folders to hand over; null when they are not to be dragged, and the reason is on screen.
    /// </returns>
    internal async Task<List<string>?> PrepareDragAsync(DiskPage page, IReadOnlyList<DiskItem> items)
    {
        string folder = Path.Combine(DragFolder, Guid.NewGuid().ToString("N"));
        CancellationToken stop = page.BeginCopy();
        try
        {
            DiskCopy copy = await Task.Run(() => DiskCopy.Plan(page.Disk, items, folder, page.VirusOf, stop));
            if (copy.Infected > 0)
            {
                // No question can be asked with the mouse button held down.
                SetError("There is a virus in what is dragged. Use Copy to PC: it asks what to do with infected files.");
                return null;
            }

            if (copy.Bytes > MostDragged)
            {
                SetError("This is too much to drag (" + copy.Bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes). Use Copy to PC.");
                return null;
            }

            CopyResult result = await Task.Run(() => copy.Run(replace: false, withInfected: false, null, stop));
            if (result.Problems.Count > 0 || result.WasStopped)
            {
                if (result.Problems.Count > 0)
                {
                    SetError("Not dragged: not everything can be read. " + DiskReport.Visible(result.Problems[0]) + ". Copy to PC copies the rest.");
                }

                return null;
            }

            List<string> paths = new List<string>();
            for (int i = 0; i < copy.Items.Count; i++)
            {
                // What is inside a dragged folder comes with it.
                if (string.Equals(Path.GetDirectoryName(copy.Items[i].Target), folder, FilePaths.Comparison))
                {
                    paths.Add(copy.Items[i].Target);
                }
            }

            return paths;
        }
        finally
        {
            page.EndCopy();
        }
    }

    // The copies made for dragging go when the window closes: Explorer has long read them then. One that is still held
    // by another program stays in the PC's temporary folder.
    private void RemoveDragged()
    {
        try
        {
            if (Directory.Exists(DragFolder))
            {
                Directory.Delete(DragFolder, recursive: true);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // The program is closing; there is nobody left to tell, and Windows clears that folder itself.
        }
    }

    // ---------------------------------------------------------------------------------------
    // for the MCP server
    // ---------------------------------------------------------------------------------------

    private static string ListFolder(DiskPage page)
    {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < page.Rows.Count; i++)
        {
            DiskFileRow row = page.Rows[i];
            text.Append(row.Item.IsFolder ? "folder" : "file").Append('\t').Append(row.Item.Path).Append('\t')
                .Append(row.Item.IsFolder ? string.Empty : row.Item.Size.ToString(CultureInfo.InvariantCulture)).Append('\t')
                .Append(row.ChangedText).Append('\t').Append(row.Protection).Append('\t').Append(row.Scan).Append('\t').Append(row.Comment).Append('\n');
        }

        return text.Length == 0 ? page.ListHint.Text! : text.ToString();
    }

    private static string ReadLines(DiskPage page, string? from)
    {
        int first = 1;
        if (!string.IsNullOrEmpty(from) && (!int.TryParse(from, NumberStyles.None, CultureInfo.InvariantCulture, out first) || first < 1))
        {
            throw new ArgumentException("The line is a number from 1.");
        }

        StringBuilder text = new StringBuilder();
        for (int i = first - 1; i < page.ShownLines.Count && i < first - 1 + MostLines; i++)
        {
            text.Append(page.ShownLines[i]).Append('\n');
        }

        return text.Length == 0 ? "Nothing to show: " + page.FileHeading.Text + " " + page.FileNote.Text : text.ToString();
    }
}
