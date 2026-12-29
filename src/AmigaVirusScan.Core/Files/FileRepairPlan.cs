//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System.Collections.Generic;

namespace AmigaVirusScan.Core;

/// <summary>
/// What a repair does with one infected file.
/// </summary>
public enum FileRepairStep
{
    /// <summary>
    /// The virus is taken out and the program stays.
    /// </summary>
    TakeOut = 0,

    /// <summary>
    /// The whole file is the virus, so the file is deleted.
    /// </summary>
    Delete,

    /// <summary>
    /// The file stays as it is; the note says why.
    /// </summary>
    Leave,
}

/// <summary>
/// One infected file and what a repair does with it.
/// </summary>
/// <param name="Path">
/// The path on the disk.
/// </param>
/// <param name="Virus">
/// The name of the virus.
/// </param>
/// <param name="Step">
/// What is done.
/// </param>
/// <param name="Note">
/// What else happens, or why nothing does; empty when there is nothing to add.
/// </param>
public sealed record FileRepairItem(string Path, string Virus, FileRepairStep Step, string Note)
{
    /// <summary>
    /// The path in a form that can be shown: some viruses have a name of invisible characters.
    /// </summary>
    public string ShownPath => DiskReport.Visible(Path);

    /// <summary>
    /// Says in one line what is done with the file.
    /// </summary>
    /// <param name="deleteViruses">
    /// Whether files that are a virus as a whole may be deleted.
    /// </param>
    /// <param name="done">
    /// <see langword="true"/> after the repair, <see langword="false"/> before it.
    /// </param>
    /// <returns>
    /// The path, the virus and what happens.
    /// </returns>
    public string Describe(bool deleteViruses, bool done)
    {
        string text = ShownPath + ": " + Step switch
        {
            FileRepairStep.TakeOut => Virus + (done ? " taken out." : " will be taken out."),
            FileRepairStep.Delete when deleteViruses => "the whole file is " + Virus + (done ? ", deleted." : ", will be deleted."),
            FileRepairStep.Delete => "the whole file is " + Virus + ", which can only be deleted. It stays.",
            _ => Virus + (done ? " is still in it." : " stays in it."),
        };
        return Note.Length == 0 || (Step == FileRepairStep.Delete && !deleteViruses) ? text : text + " " + Note;
    }

    // The file as it was when the plan was made. A file that is another one by now is not touched.
    internal byte[] Fingerprint { get; init; } = [];

    // The program without the virus.
    internal byte[]? NewContent { get; init; }

    // Where the virus hid the program whose place it took.
    internal string? HiddenOriginal { get; init; }

    // The start-up script, and its text without the line the virus put in.
    internal string? Script { get; init; }

    internal byte[]? NewScript { get; init; }
}

/// <summary>
/// Everything a repair of the files on one disk image would do. Making it changes nothing.
/// </summary>
public sealed class FileRepairPlan
{
    internal FileRepairPlan(string imagePath, IReadOnlyList<FileRepairItem> items, int scrambledBlocks, bool isHardDisk)
    {
        ImagePath = imagePath;
        IsHardDisk = isHardDisk;
        Items = items;
        ScrambledBlocks = scrambledBlocks;
        for (int i = 0; i < items.Count; i++)
        {
            TakeOuts += items[i].Step == FileRepairStep.TakeOut ? 1 : 0;
            Deletes += items[i].Step == FileRepairStep.Delete ? 1 : 0;
        }
    }

    /// <summary>
    /// The disk image.
    /// </summary>
    public string ImagePath { get; }

    /// <summary>
    /// <see langword="true"/> for a hard disk image, which has no boot block of a floppy.
    /// </summary>
    public bool IsHardDisk { get; }

    /// <summary>
    /// The infected files.
    /// </summary>
    public IReadOnlyList<FileRepairItem> Items { get; }

    /// <summary>
    /// How many blocks the Saddam virus has scrambled. They are put right.
    /// </summary>
    public int ScrambledBlocks { get; }

    /// <summary>
    /// The files whose blocks are put right, when the plan is for picked files only and not for the whole disk; empty otherwise.
    /// </summary>
    public IReadOnlyList<string> UnscrambledFiles { get; internal init; } = [];

    // What each of those files is afterwards.
    internal IReadOnlyList<byte[]> UnscrambledFingerprints { get; init; } = [];

    // Their numbers on the disk, from SaddamScrambling.Files. Null puts every scrambled block right.
    internal List<uint>? OnlyFiles { get; init; }

    /// <summary>
    /// How many files the virus is taken out of.
    /// </summary>
    public int TakeOuts { get; }

    /// <summary>
    /// How many files are a virus as a whole and are deleted, when that is allowed.
    /// </summary>
    public int Deletes { get; }

    /// <summary>
    /// Tells whether there is anything to do.
    /// </summary>
    /// <param name="deleteViruses">
    /// Whether files that are a virus as a whole may be deleted.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when a repair would change the image.
    /// </returns>
    public bool HasWork(bool deleteViruses) => TakeOuts > 0 || ScrambledBlocks > 0 || (deleteViruses && Deletes > 0);
}

/// <summary>
/// What a repair of the files on one disk image did.
/// </summary>
/// <param name="TakenOut">
/// The files a virus was taken out of.
/// </param>
/// <param name="Deleted">
/// The files that were deleted.
/// </param>
/// <param name="Left">
/// The infected files that are still there.
/// </param>
/// <param name="ScrambledBlocks">
/// How many scrambled blocks were put right.
/// </param>
/// <param name="BackupPath">
/// Where the image as it was is kept, or <see langword="null"/> when nothing was changed.
/// </param>
public sealed record FileRepairResult(
    IReadOnlyList<FileRepairItem> TakenOut,
    IReadOnlyList<FileRepairItem> Deleted,
    IReadOnlyList<FileRepairItem> Left,
    int ScrambledBlocks,
    string? BackupPath);
