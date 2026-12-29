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

namespace AmigaVirusScan.Core;

/// <summary>
/// The file that tells what the programs have changed on disk images: when, on which image, what, and where the old
/// image is kept.
/// </summary>
/// <remarks>
/// It is plain text, one entry after the other with an empty line between them. The window and the command line write to
/// the same file, and nothing is ever taken out of it.
/// </remarks>
public sealed class ChangeLog
{
    /// <summary>
    /// The name of the file.
    /// </summary>
    public const string FileName = "changes.log";

    /// <summary>
    /// Initializes a new instance of the <see cref="ChangeLog"/> class. Nothing is made on the PC until the first entry.
    /// </summary>
    /// <param name="folder">
    /// The folder of the file.
    /// </param>
    public ChangeLog(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        FilePath = Path.Combine(folder, FileName);
    }

    /// <summary>
    /// Gets the path of the file.
    /// </summary>
    public string FilePath { get; }

    /// <summary>
    /// Adds an entry with the time of now.
    /// </summary>
    /// <param name="imagePath">
    /// The disk image that was changed.
    /// </param>
    /// <param name="done">
    /// What was done, a line for each thing.
    /// </param>
    /// <exception cref="IOException">
    /// The file cannot be written.
    /// </exception>
    /// <exception cref="UnauthorizedAccessException">
    /// The file cannot be written.
    /// </exception>
    public void Add(string imagePath, IReadOnlyList<string> done)
    {
        ArgumentNullException.ThrowIfNull(imagePath);
        ArgumentNullException.ThrowIfNull(done);

        StringBuilder entry = new();
        entry.Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)).Append("  ").Append(Path.GetFullPath(imagePath)).Append(Environment.NewLine);
        for (int i = 0; i < done.Count; i++)
        {
            entry.Append("    ").Append(done[i]).Append(Environment.NewLine);
        }

        entry.Append(Environment.NewLine);
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);

        // One write, so the entries of two programs do not mix. When both write at once, one waits a moment.
        using FileStream file = FileOpener.Open(FilePath, FileMode.Append, FileAccess.Write, FileShare.Read);
        file.Write(Encoding.UTF8.GetBytes(entry.ToString()));
    }

    /// <summary>
    /// Reads the entries.
    /// </summary>
    /// <returns>
    /// The entries, the newest first; empty when nothing was changed yet.
    /// </returns>
    /// <exception cref="IOException">
    /// The file cannot be read.
    /// </exception>
    /// <exception cref="UnauthorizedAccessException">
    /// The file cannot be read.
    /// </exception>
    public IReadOnlyList<string> Read()
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        string text;
        using (FileStream file = FileOpener.Open(FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            using StreamReader reader = new(file, Encoding.UTF8);
            text = reader.ReadToEnd().Replace("\r\n", "\n", StringComparison.Ordinal);
        }

        string[] parts = text.Split("\n\n", StringSplitOptions.RemoveEmptyEntries);
        List<string> entries = new(parts.Length);
        for (int i = parts.Length - 1; i >= 0; i--)
        {
            string entry = parts[i].Trim('\n');
            if (entry.Length > 0)
            {
                entries.Add(entry);
            }
        }

        return entries;
    }

    /// <summary>
    /// Says what a repair of files did, for an entry.
    /// </summary>
    /// <param name="plan">
    /// The plan of the repair.
    /// </param>
    /// <param name="result">
    /// What the repair gave.
    /// </param>
    /// <returns>
    /// A line for each file, for the unscrambled blocks and for the kept image.
    /// </returns>
    public static IReadOnlyList<string> Lines(FileRepairPlan plan, FileRepairResult result)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(result);

        List<string> lines = [];
        for (int i = 0; i < result.TakenOut.Count; i++)
        {
            lines.Add(result.TakenOut[i].Describe(deleteViruses: true, done: true));
        }

        for (int i = 0; i < result.Deleted.Count; i++)
        {
            lines.Add(result.Deleted[i].Describe(deleteViruses: true, done: true));
        }

        for (int i = 0; i < result.Left.Count; i++)
        {
            lines.Add(result.Left[i].Describe(deleteViruses: false, done: true));
        }

        for (int i = 0; i < plan.UnscrambledFiles.Count; i++)
        {
            lines.Add(DiskReport.Visible(plan.UnscrambledFiles[i]) + ": unscrambled.");
        }

        if (result.ScrambledBlocks > 0)
        {
            lines.Add("Blocks scrambled by the Saddam virus put right: " + result.ScrambledBlocks.ToString(CultureInfo.InvariantCulture) + ".");
        }

        AddKept(lines, result.BackupPath);
        return lines;
    }

    /// <summary>
    /// Says what a change of the boot block did, for an entry.
    /// </summary>
    /// <param name="before">
    /// What was found in the old boot block; empty when it is not known.
    /// </param>
    /// <param name="result">
    /// What the change gave.
    /// </param>
    /// <returns>
    /// The old boot block, the new one, and where the old one is saved.
    /// </returns>
    public static IReadOnlyList<string> Lines(string before, RepairResult result)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(result);

        List<string> lines = [(before.Length == 0 ? "Boot block replaced. " : "Boot block replaced. It was: " + before + ". ") + result.Summary];
        lines.Add(result.BackupPath is null ? "The old boot block was not saved." : "Old boot block saved in " + result.BackupPath);
        return lines;
    }

    /// <summary>
    /// Adds the line that tells where the image as it was is kept.
    /// </summary>
    /// <param name="lines">
    /// The lines of the entry.
    /// </param>
    /// <param name="backupPath">
    /// The kept image; with <see langword="null"/> no line is added.
    /// </param>
    public static void AddKept(ICollection<string> lines, string? backupPath)
    {
        ArgumentNullException.ThrowIfNull(lines);
        if (backupPath is not null)
        {
            lines.Add("The image as it was is kept in " + backupPath);
        }
    }
}
