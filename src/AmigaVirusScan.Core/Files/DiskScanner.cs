//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using RetroIO.Storage.Core;

namespace AmigaVirusScan.Core;

/// <summary>
/// The judgement on a whole disk: its boot block and its files together.
/// </summary>
public enum DiskVerdict
{
    /// <summary>
    /// The files were not checked, and there is no boot block to judge. Only hard disks and archives get this.
    /// </summary>
    NotChecked = 0,

    /// <summary>
    /// No virus. For a floppy, <see cref="DiskScanResult.Boot"/> says more about the boot block.
    /// </summary>
    NoVirus,

    /// <summary>
    /// The boot block, or that of a disk image inside, is unknown and behaves like a virus.
    /// </summary>
    Suspicious,

    /// <summary>
    /// A virus in the boot block, in a file, or in both.
    /// </summary>
    Virus,
}

/// <summary>
/// Everything found out about one disk image.
/// </summary>
public sealed class DiskScanResult
{
    internal DiskScanResult(string path, ScanResult? boot, string? secondOpinion, FileScanResult? files, string filesNote)
    {
        Path = path;
        Boot = boot;
        SecondOpinion = secondOpinion;
        Files = files;
        FilesNote = filesNote;
    }

    /// <summary>
    /// The image file.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// The boot block of a floppy; <see langword="null"/> for a hard disk and an archive.
    /// </summary>
    public ScanResult? Boot { get; }

    /// <summary>
    /// The name the Amiga virus library gives the boot block when it calls it a virus and our own check
    /// does not; otherwise <see langword="null"/>. It does not change the verdict: the library also calls
    /// boot blocks viruses that are virus killers.
    /// </summary>
    public string? SecondOpinion { get; }

    /// <summary>
    /// What was found in the files; <see langword="null"/> when they were not checked.
    /// </summary>
    public FileScanResult? Files { get; }

    /// <summary>
    /// Why the files were not checked; empty when they were.
    /// </summary>
    public string FilesNote { get; }

    /// <summary>
    /// <see langword="true"/> for a hard disk image.
    /// </summary>
    public bool IsHardDisk => Boot is null && !IsArchive;

    /// <summary>
    /// <see langword="true"/> for an LhA or LZX archive. Its files are checked, and it is never changed.
    /// </summary>
    public bool IsArchive => ArchiveType.Length > 0;

    /// <summary>
    /// The kind of archive, <c>LhA</c> or <c>LZX</c>; empty for a disk.
    /// </summary>
    public string ArchiveType { get; init; } = string.Empty;

    /// <summary>
    /// How many files have a virus.
    /// </summary>
    public int InfectedFiles => Files?.Infected.Count ?? 0;

    /// <summary>
    /// The judgement on the whole disk.
    /// </summary>
    public DiskVerdict Verdict
    {
        get
        {
            if (InfectedFiles > 0 || Boot?.Verdict == ScanVerdict.Virus)
            {
                return DiskVerdict.Virus;
            }

            if (Boot?.Verdict == ScanVerdict.Suspicious || Files?.Suspicious > 0)
            {
                return DiskVerdict.Suspicious;
            }

            if (Boot is not null)
            {
                return DiskVerdict.NoVirus;
            }

            return Files is null || Files.FilesChecked == 0 && Files.NotChecked.Count > 0 ? DiskVerdict.NotChecked : DiskVerdict.NoVirus;
        }
    }

    /// <summary>
    /// <see langword="true"/> when the boot block should be replaced. An infected file is reported and not
    /// repaired.
    /// </summary>
    public bool NeedsBootRepair => Boot?.NeedsRepair == true;

    /// <summary>
    /// <see langword="true"/> when a file on the disk is infected, or was scrambled by the Saddam virus. Files
    /// in an archive, or in a disk image that is itself a file on the disk, do not count: those are only read.
    /// </summary>
    public bool NeedsFileRepair
    {
        get
        {
            for (int i = 0; !IsArchive && Files is not null && i < Files.All.Count; i++)
            {
                if (!Files.All[i].IsInside && (Files.All[i].IsScrambled || (Files.All[i].State == ScannedFileState.Infected && !Files.All[i].IsOpened)))
                {
                    return true;
                }
            }

            return false;
        }
    }
}

/// <summary>
/// Scans whole disk images and archives: the boot block of a floppy, and the files of floppies, hard disks and
/// LhA and LZX archives.
/// </summary>
/// <remarks>
/// One object must be used by one thread at a time.
/// </remarks>
public sealed class DiskScanner
{
    /// <summary>
    /// Why the files of a disk were not checked when there is no virus library.
    /// </summary>
    public const string NoLibraryNote = "Files were not checked: that needs the Amiga virus library, which is not downloaded.";

    /// <summary>
    /// Why the files of a disk were not checked when it was not asked for.
    /// </summary>
    public const string SwitchedOffNote = "Files were not checked: checking files is switched off.";

    /// <summary>
    /// Why the files of a copy-protected disk were not checked.
    /// </summary>
    public const string OwnFormatNote = "Files were not checked: this is a copy-protected disk, and part of it is in a format of the game's own. Its boot block was checked.";

    /// <summary>
    /// Why the files of a packed floppy were not checked; what is missing follows it.
    /// </summary>
    public const string NotWholeNote = "Files were not checked: the .dms file does not hold the whole floppy. Its boot block was checked. ";

    private readonly BootBlockScanner _boot;
    private readonly IVirusLibrary? _library;
    private readonly bool _checkFiles;

    /// <summary>
    /// Creates a scanner.
    /// </summary>
    /// <param name="library">
    /// The Amiga virus library; <see langword="null"/> when it is not there. Boot blocks are checked
    /// without it.
    /// </param>
    /// <param name="checkFiles">
    /// <see langword="false"/> to look at boot blocks only.
    /// </param>
    /// <param name="boot">
    /// The boot block scanner to use; <see langword="null"/> for a new one with the built-in list.
    /// </param>
    public DiskScanner(IVirusLibrary? library, bool checkFiles = true, BootBlockScanner? boot = null)
    {
        _library = library;
        _checkFiles = checkFiles;
        _boot = boot ?? new BootBlockScanner();
    }

    /// <summary>
    /// Scans one image.
    /// </summary>
    /// <param name="path">
    /// The image file. <see cref="AmigaDisk.CanBeFloppy"/> says whether it is read as a floppy or a hard disk.
    /// </param>
    /// <param name="progress">
    /// Told about each file on the disk; may be <see langword="null"/>.
    /// </param>
    /// <returns>
    /// What was found.
    /// </returns>
    /// <exception cref="AdfFormatException">
    /// The file is not an Amiga disk image or archive this tool reads.
    /// </exception>
    /// <exception cref="IOException">
    /// The file could not be read.
    /// </exception>
    public DiskScanResult ScanFile(string path, FileScanner.Progress? progress = null)
    {
        ArgumentNullException.ThrowIfNull(path);

        if (AmigaDisk.IsArchive(path))
        {
            return ScanArchive(path, progress);
        }

        if (!AmigaDisk.CanBeFloppy(path))
        {
            using IFileSystemDriver? disk = AmigaDisk.OpenHardDisk(path);
            if (disk is not null)
            {
                FileScanResult? files = CheckFiles(disk, null, progress, out string note);
                return new DiskScanResult(path, null, null, files, note);
            }

            if (path.EndsWith(".hdf", StringComparison.OrdinalIgnoreCase))
            {
                throw new AdfFormatException("This hard disk image has no Amiga partition table and no AmigaDOS file system that can be read.");
            }
        }

        return Scan(AdfImage.Load(path), progress);
    }

    /// <summary>
    /// Scans a floppy image that is already loaded.
    /// </summary>
    /// <param name="image">
    /// The floppy.
    /// </param>
    /// <param name="progress">
    /// Told about each file on the disk; may be <see langword="null"/>.
    /// </param>
    /// <returns>
    /// What was found.
    /// </returns>
    public DiskScanResult Scan(AdfImage image, FileScanner.Progress? progress = null)
    {
        ArgumentNullException.ThrowIfNull(image);

        ScanResult boot = _boot.Scan(image);
        string? secondOpinion = null;
        if (_library is not null && boot.Verdict != ScanVerdict.Virus)
        {
            try
            {
                BootCheck check = _library.CheckBootBlock(image.BootBlockBytes);
                secondOpinion = check.IsVirus ? check.Name : null;
            }
            catch (VirusLibraryException)
            {
                // Our own check has judged the block already. This one only adds a remark, and there is none.
            }
        }

        if (_library is null || !_checkFiles)
        {
            return new DiskScanResult(image.Path, boot, secondOpinion, null, _checkFiles ? NoLibraryNote : SwitchedOffNote);
        }

        // The missing tracks read as zeros, so a file that lies on them would be checked as something it is not.
        if (image.TracksInOwnFormat > 0)
        {
            return new DiskScanResult(image.Path, boot, secondOpinion, null, OwnFormatNote);
        }

        // The same with what is missing from a packed floppy.
        if (image.Missing.Length > 0)
        {
            return new DiskScanResult(image.Path, boot, secondOpinion, null, NotWholeNote + image.Missing);
        }

        using IFileSystemDriver? disk = AmigaDisk.OpenFloppy(image, out string whyNot);
        if (disk is null)
        {
            return new DiskScanResult(image.Path, boot, secondOpinion, null, whyNot);
        }

        using IFileSystemDriver? unscrambled = AmigaDisk.OpenUnscrambled(image);
        FileScanResult? files = CheckFiles(disk, unscrambled, progress, out string note);
        return new DiskScanResult(image.Path, boot, secondOpinion, files, note);
    }

    private DiskScanResult ScanArchive(string path, FileScanner.Progress? progress)
    {
        try
        {
            using IFileSystemDriver archive = AmigaDisk.OpenArchive(FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read), out string damage);
            FileScanResult? files = CheckFiles(archive, null, progress, out string note, damage);
            return new DiskScanResult(path, null, null, files, note) { ArchiveType = archive.FileSystemType == "LZX" ? "LZX" : "LhA" };
        }
        catch (InvalidDataException error)
        {
            throw new AdfFormatException("This archive cannot be opened: " + error.Message);
        }
    }

    private FileScanResult? CheckFiles(IFileSystemDriver disk, IFileSystemDriver? unscrambled, FileScanner.Progress? progress, out string note, string damage = "")
    {
        if (!_checkFiles || _library is null)
        {
            note = _checkFiles ? NoLibraryNote : SwitchedOffNote;
            return null;
        }

        note = string.Empty;
        return FileScanner.Scan(disk, _library, progress, unscrambled, _boot, damage);
    }
}
