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
using RetroIO.Storage.Core;

namespace AmigaVirusScan.Core;

/// <summary>
/// Lists the folders and reads the files of one disk image or archive. It only reads: the image is never changed.
/// </summary>
/// <remarks>
/// A floppy is read into memory when it is opened. A hard disk image stays open, and other programs can read it
/// meanwhile, until <see cref="Dispose"/>. Every call can come from any thread; they are done one at a time.
/// </remarks>
public sealed class DiskBrowser : IDisposable
{
    private readonly Lock _gate = new();
    private readonly IFileSystemDriver _disk;
    private readonly IFileSystemDriver? _unscrambled;
    private bool _disposed;

    private DiskBrowser(string path, IFileSystemDriver disk, IFileSystemDriver? unscrambled, bool isHardDisk)
    {
        Path = path;
        _disk = disk;
        _unscrambled = unscrambled;
        IsHardDisk = isHardDisk;
        Label = disk.VolumeLabel;
    }

    /// <summary>
    /// Gets the image file.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// Gets the name the Amiga shows for the disk; empty when it has none, and for a hard disk with partitions.
    /// </summary>
    public string Label { get; }

    /// <summary>
    /// Gets a value indicating whether the image is a hard disk.
    /// </summary>
    public bool IsHardDisk { get; }

    /// <summary>
    /// Gets a value indicating whether it is an LhA or LZX archive. An archive is only read, never changed.
    /// </summary>
    public bool IsArchive { get; private init; }

    /// <summary>
    /// Opens a disk image or an archive.
    /// </summary>
    /// <param name="path">
    /// The image file: a floppy, packed with gzip or not, a hard disk, or an LhA or LZX archive.
    /// </param>
    /// <returns>
    /// The opened disk.
    /// </returns>
    /// <exception cref="AdfFormatException">
    /// Thrown when the image has no files that can be listed; the message says why.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the image file cannot be read.
    /// </exception>
    public static DiskBrowser Open(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (AmigaDisk.IsArchive(path))
        {
            try
            {
                return new DiskBrowser(path, AmigaDisk.OpenArchive(FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read), out _), null, isHardDisk: false) { IsArchive = true };
            }
            catch (InvalidDataException error)
            {
                throw new AdfFormatException("This archive cannot be opened: " + error.Message);
            }
        }

        if (!AmigaDisk.CanBeFloppy(path))
        {
            IFileSystemDriver? hardDisk = AmigaDisk.OpenHardDisk(path);
            if (hardDisk is not null)
            {
                return new DiskBrowser(path, hardDisk, null, isHardDisk: true);
            }

            if (path.EndsWith(".hdf", StringComparison.OrdinalIgnoreCase))
            {
                throw new AdfFormatException("This hard disk image has no Amiga partition table and no AmigaDOS file system that can be read.");
            }
        }

        AdfImage image = AdfImage.Load(path);
        if (image.TracksInOwnFormat > 0)
        {
            throw new AdfFormatException("The files on this disk cannot be listed: it is copy-protected, and part of it is in a format of the game's own.");
        }

        if (image.Missing.Length > 0)
        {
            throw new AdfFormatException("The files on this disk cannot be listed: the .dms file does not hold the whole floppy. " + image.Missing);
        }

        IFileSystemDriver floppy = AmigaDisk.OpenFloppy(image, out _)
            ?? throw new AdfFormatException("This disk has no files to list: there is no AmigaDOS file system on it. Many games start from the boot block and read the disk in their own way.");
        return new DiskBrowser(path, floppy, AmigaDisk.OpenUnscrambled(image), isHardDisk: false);
    }

    /// <summary>
    /// Says what is missing from the list of a folder on a damaged disk.
    /// </summary>
    /// <param name="folder">
    /// The path of the folder; <c>/</c> is the disk itself.
    /// </param>
    /// <returns>
    /// The damage, in one line; empty when the list is complete.
    /// </returns>
    /// <exception cref="IOException">
    /// The folder is not there.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// The folder itself is damaged, so that nothing of it can be listed.
    /// </exception>
    public string DamageIn(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return AmigaDisk.DamageIn(_disk, folder);
        }
    }

    /// <summary>
    /// Lists a folder: its folders first, then its files, each by name.
    /// </summary>
    /// <param name="folder">
    /// The path of the folder; <c>/</c> for the top of the disk.
    /// </param>
    /// <returns>
    /// What is in the folder.
    /// </returns>
    /// <exception cref="IOException">
    /// Thrown when the folder is not there.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Thrown when the disk is damaged at that place.
    /// </exception>
    public IReadOnlyList<DiskItem> List(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        DirectoryEntry[] entries;
        HashSet<int>? hidden;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            entries = _disk.ListDirectory(folder);
            hidden = DoubleNames.Find(_disk, entries);
        }

        List<DiskItem> items = new(entries.Length);
        for (int i = 0; i < entries.Length; i++)
        {
            FileMetadata entry = entries[i].Metadata;
            bool isPartition = entry.HasProperty("PartitionNumber");
            items.Add(new DiskItem(
                entry.Path,
                entries[i].Name,
                entry.IsDirectory || isPartition,
                entry.IsDirectory || isPartition ? 0 : entry.Size,
                entry.ModifiedTime)
            {
                Protection = isPartition ? string.Empty : entry.Attributes ?? string.Empty,
                Comment = entry.GetProperty<string>("Comment") ?? string.Empty,
                IsLink = entry.FileType is "HARD LINK" or "SOFT LINK",

                // RetroIO shows a partition whose file system it cannot read as something that is not a folder.
                WhyNot = isPartition && !entry.IsDirectory ? "this partition has a file system that cannot be read (" + entry.FileType + ")"
                    : hidden is not null && hidden.Contains(i) ? DoubleNames.Reason : null,
            });
        }

        items.Sort(static (a, b) => a.IsFolder != b.IsFolder
            ? a.IsFolder ? -1 : 1
            : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return items;
    }

    /// <summary>
    /// Reads a file. One that the Saddam virus scrambled is given as it was before.
    /// </summary>
    /// <param name="path">
    /// The path of the file on the Amiga disk.
    /// </param>
    /// <returns>
    /// The content.
    /// </returns>
    /// <exception cref="IOException">
    /// Thrown when the file is not there.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Thrown when the disk is damaged at that place.
    /// </exception>
    public DiskContent Read(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            byte[] content = FileScanner.ReadFile(_disk, _unscrambled, path, out bool wasScrambled);
            return new DiskContent(content, wasScrambled) { Damage = AmigaDisk.DamageOfFile(wasScrambled ? _unscrambled! : _disk, path) };
        }
    }

    /// <summary>
    /// Closes the image. A call that is under way ends first.
    /// </summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (!_disposed)
            {
                _disposed = true;
                _disk.Dispose();
                _unscrambled?.Dispose();
            }
        }
    }
}
