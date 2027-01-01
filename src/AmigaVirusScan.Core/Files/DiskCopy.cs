//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace AmigaVirusScan.Core;

/// <summary>
/// Copies files and folders from an Amiga disk to a folder on the PC.
/// </summary>
/// <remarks>
/// It is done in two steps, so a program can ask in between: <see cref="Plan"/> finds out what there is to copy, which
/// files the PC has already and which have a virus in them; <see cref="Run"/> does it. Dates are kept. Windows has no
/// place for the Amiga's comment and protection letters, so those are not copied.
/// </remarks>
public sealed class DiskCopy
{
    // Folders inside each other. A damaged disk can hold a folder that leads back to itself.
    private const int DeepestFolder = 100;

    private readonly DiskBrowser _disk;
    private readonly List<CopyItem> _items = [];
    private readonly List<string> _problems = [];

    private DiskCopy(DiskBrowser disk)
    {
        _disk = disk;
    }

    /// <summary>
    /// Finds the virus the last scan found in a file.
    /// </summary>
    /// <param name="path">
    /// The path of the file on the Amiga disk.
    /// </param>
    /// <returns>
    /// The name of the virus, or null.
    /// </returns>
    public delegate string? VirusOf(string path);

    /// <summary>
    /// Says which file is being copied.
    /// </summary>
    /// <param name="path">
    /// The path of the file on the Amiga disk.
    /// </param>
    /// <param name="number">
    /// Its number, from 1.
    /// </param>
    public delegate void Progress(string path, int number);

    /// <summary>
    /// Gets what will be copied, each folder before the files in it.
    /// </summary>
    public IReadOnlyList<CopyItem> Items => _items;

    /// <summary>
    /// Gets what cannot be copied, found while planning.
    /// </summary>
    public IReadOnlyList<string> Problems => _problems;

    /// <summary>
    /// Gets the number of files.
    /// </summary>
    public int Files { get; private set; }

    /// <summary>
    /// Gets the size of all files together.
    /// </summary>
    public long Bytes { get; private set; }

    /// <summary>
    /// Gets the number of files the PC has already.
    /// </summary>
    public int Existing { get; private set; }

    /// <summary>
    /// Gets the number of files with a virus in them.
    /// </summary>
    public int Infected { get; private set; }

    /// <summary>
    /// Finds out what there is to copy. Nothing is written.
    /// </summary>
    /// <param name="disk">
    /// The disk.
    /// </param>
    /// <param name="sources">
    /// The files and folders to copy. A folder is copied with everything in it.
    /// </param>
    /// <param name="folder">
    /// The folder on the PC. It does not have to exist.
    /// </param>
    /// <param name="virusOf">
    /// Tells which files have a virus; null when nothing is known.
    /// </param>
    /// <param name="stop">
    /// Stops the search.
    /// </param>
    /// <returns>
    /// The plan.
    /// </returns>
    public static DiskCopy Plan(DiskBrowser disk, IReadOnlyList<DiskItem> sources, string folder, VirusOf? virusOf = null, CancellationToken stop = default)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(folder);
        DiskCopy copy = new(disk);
        string above = sources.Count == 0 ? string.Empty : sources[0].Path.Substring(0, sources[0].Path.LastIndexOf('/'));
        if (sources.Count > 0 && sources.Count == disk.List(above.Length == 0 ? "/" : above).Count)
        {
            copy.AddDamage(above.Length == 0 ? "/" : above); // everything in this folder was asked for
        }

        copy.AddAll(sources, Path.GetFullPath(folder), virusOf, 0, stop);
        return copy;
    }

    /// <summary>
    /// Copies what was planned.
    /// </summary>
    /// <param name="replace">
    /// True to replace files the PC has already; false leaves those as they are.
    /// </param>
    /// <param name="withInfected">
    /// True to copy files with a virus in them too; false leaves them out.
    /// </param>
    /// <param name="progress">
    /// Told about each file; null for nobody.
    /// </param>
    /// <param name="stop">
    /// Stops the copying after the file that is being copied.
    /// </param>
    /// <returns>
    /// What came of it. A file that cannot be read or written does not stop the others.
    /// </returns>
    public CopyResult Run(bool replace, bool withInfected, Progress? progress = null, CancellationToken stop = default)
    {
        List<string> problems = [.. _problems];
        List<CopyItem> newFolders = [];
        int files = 0;
        int scrambled = 0;
        List<CopyItem> renamed = [];
        List<string> damaged = [];
        int leftOut = 0;
        long bytes = 0;
        int number = 0;
        for (int i = 0; i < _items.Count && !stop.IsCancellationRequested; i++)
        {
            CopyItem item = _items[i];
            try
            {
                if (item.Source.IsFolder)
                {
                    if (!Directory.Exists(item.Target))
                    {
                        Directory.CreateDirectory(item.Target);
                        newFolders.Add(item);
                    }

                    AddRenamed(item, renamed);
                    continue;
                }

                number++;
                if (item.Exists && !replace || item.Virus is not null && !withInfected)
                {
                    leftOut++;
                    continue;
                }

                progress?.Invoke(item.Source.Path, number);
                DiskContent content = _disk.Read(item.Source.Path);
                Write(item, content.Bytes, item.Exists);
                files++;
                bytes += content.Bytes.Length;
                scrambled += content.WasScrambled ? 1 : 0;
                if (content.Damage.Length > 0)
                {
                    damaged.Add(item.Source.Path + ": " + content.Damage);
                }

                AddRenamed(item, renamed);
            }
            catch (Exception error) when (FileScanner.IsDiskError(error) || error is UnauthorizedAccessException)
            {
                problems.Add(item.Source.Path + ": " + error.Message);
            }
        }

        // Last, because every file written into a folder changes the folder's date.
        for (int i = newFolders.Count - 1; i >= 0; i--)
        {
            if (newFolders[i].Source.Changed is DateTime changed)
            {
                try
                {
                    Directory.SetLastWriteTime(newFolders[i].Target, changed);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    problems.Add(newFolders[i].Source.Path + ": the date of the folder could not be set. " + error.Message);
                }
            }
        }

        return new CopyResult(files, bytes, scrambled, renamed, leftOut, problems, stop.IsCancellationRequested) { Damaged = damaged };
    }

    private static void AddRenamed(CopyItem item, List<CopyItem> renamed)
    {
        if (item.IsRenamed)
        {
            renamed.Add(item);
        }
    }

    // Written beside the target first and then given its name: a full disk or a pulled plug never leaves half a file
    // under the real name, or destroys the one that is replaced. Without replace the last step refuses when a file by
    // that name has come since the plan was made.
    private static void Write(CopyItem item, byte[] content, bool replace)
    {
        string? folder = Path.GetDirectoryName(item.Target);
        if (folder is not null)
        {
            Directory.CreateDirectory(folder);
        }

        string part = item.Target + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".part";
        try
        {
            using (FileStream stream = new(part, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(content);
                stream.Flush();
                if (item.Source.Changed is DateTime changed)
                {
                    File.SetLastWriteTime(stream.SafeFileHandle, changed);
                }
            }

            FileOpener.Move(part, item.Target, replace);
        }
        catch
        {
            File.Delete(part);
            throw;
        }
    }

    private void AddAll(IReadOnlyList<DiskItem> sources, string folder, VirusOf? virusOf, int depth, CancellationToken stop)
    {
        // Two Amiga names can become one on the PC: "a?" and "a*" are both "a_".
        HashSet<string> used = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < sources.Count && !stop.IsCancellationRequested; i++)
        {
            DiskItem source = sources[i];
            if (source.WhyNot is not null)
            {
                _problems.Add(source.Path + ": " + source.WhyNot);
                continue;
            }

            if (source.IsLink && source.IsFolder)
            {
                _problems.Add(source.Path + ": this is a link to a folder somewhere else on the disk; copy that folder.");
                continue;
            }

            string target = Path.Combine(folder, FreeName(PcFileName.From(source.Name), used));
            if (!source.IsFolder)
            {
                if (Directory.Exists(target))
                {
                    _problems.Add(source.Path + ": the PC has a folder called " + target + ".");
                    continue;
                }

                CopyItem file = new(source, target) { Exists = File.Exists(target), Virus = virusOf?.Invoke(source.Path) };
                _items.Add(file);
                Files++;
                Bytes += source.Size;
                Existing += file.Exists ? 1 : 0;
                Infected += file.Virus is null ? 0 : 1;
                continue;
            }

            if (File.Exists(target))
            {
                _problems.Add(source.Path + ": the PC has a file called " + target + ".");
                continue;
            }

            if (depth >= DeepestFolder)
            {
                _problems.Add(source.Path + ": the folders go deeper than " + DeepestFolder + " levels; the disk is damaged.");
                continue;
            }

            _items.Add(new CopyItem(source, target));
            IReadOnlyList<DiskItem> inside;
            try
            {
                inside = _disk.List(source.Path);
            }
            catch (Exception error) when (FileScanner.IsDiskError(error))
            {
                _problems.Add(source.Path + ": " + error.Message);
                continue;
            }

            AddDamage(source.Path);
            AddAll(inside, target, virusOf, depth + 1, stop);
        }
    }

    // A copy that leaves files out must say so.
    private void AddDamage(string folder)
    {
        string damage = _disk.DamageIn(folder);
        if (damage.Length > 0)
        {
            _problems.Add(folder + ": " + damage);
        }
    }

    private static string FreeName(string name, HashSet<string> used)
    {
        string free = name;
        for (int i = 2; !used.Add(free); i++)
        {
            free = Path.GetFileNameWithoutExtension(name) + " (" + i + ")" + Path.GetExtension(name);
        }

        return free;
    }
}
