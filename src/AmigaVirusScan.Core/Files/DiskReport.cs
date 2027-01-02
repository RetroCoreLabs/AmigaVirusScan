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
/// Turns a <see cref="DiskScanResult"/> into the text a person reads.
/// </summary>
/// <remarks>
/// Used by the command-line program and the window program, so both say the same in the same words.
/// The boot block part comes from <see cref="ScanReport"/>.
/// </remarks>
public static class DiskReport
{
    /// <summary>
    /// The word for a hard disk or an archive without a virus. They have no floppy boot block, so the boot block
    /// words do not fit them.
    /// </summary>
    public const string NoVirusWord = "NO VIRUS";

    /// <summary>
    /// The word for a hard disk or an archive whose files were not checked.
    /// </summary>
    public const string NotCheckedWord = "NOT CHECKED";

    private const string Indent = "  ";

    // More than this would push everything else off the screen. The window and --json give them all.
    private const int MostNotChecked = 20;

    /// <summary>
    /// Gives the word shown in front of a disk.
    /// </summary>
    /// <param name="result">
    /// The result.
    /// </param>
    /// <returns>
    /// <c>VIRUS</c> when there is one anywhere on the disk; otherwise the boot block's word for a floppy, and
    /// <see cref="NoVirusWord"/> or <see cref="NotCheckedWord"/> for a hard disk and an archive. A disk image inside with
    /// a suspicious boot block makes it <c>SUSPICIOUS</c>.
    /// </returns>
    public static string VerdictWord(DiskScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.Verdict == DiskVerdict.Virus)
        {
            return ScanReport.VerdictWord(ScanVerdict.Virus);
        }

        if (result.Verdict == DiskVerdict.Suspicious)
        {
            return ScanReport.VerdictWord(ScanVerdict.Suspicious);
        }

        return result.Boot is not null
            ? ScanReport.VerdictWord(result.Boot.Verdict)
            : result.Verdict == DiskVerdict.NotChecked ? NotCheckedWord : NoVirusWord;
    }

    /// <summary>
    /// Says in one line what was found.
    /// </summary>
    /// <param name="result">
    /// The result.
    /// </param>
    /// <returns>
    /// For example <c>2 infected files (Saddam Hussein). Boot block: Standard boot block (Kickstart 1.x)</c>.
    /// </returns>
    public static string Title(DiskScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        string files = string.Empty;
        if (result.InfectedFiles > 0)
        {
            files = Count(result.InfectedFiles, "infected file", "infected files") + " (" + result.Files!.Infected[0].Check.Name
                + (HasSeveralNames(result.Files) ? " and others" : string.Empty) + ")";
        }

        if (result.Boot is not null)
        {
            return files.Length == 0 ? result.Boot.Title : files + ". Boot block: " + result.Boot.Title;
        }

        if (files.Length > 0)
        {
            return files;
        }

        string kind = result.IsArchive ? "Archive" : "Hard disk";
        return result.Files is null
            ? kind
            : result.Files.Suspicious > 0 ? kind + " with " + Count(result.Files.Suspicious, "disk image whose boot block behaves", "disk images whose boot blocks behave") + " like a virus"
            : kind + ", no virus found in " + Count(result.Files.FilesChecked, "file", "files")
                + (result.Files.NotChecked.Count == 0 ? string.Empty : "; NOT everything could be checked");
    }

    /// <summary>
    /// Writes what was found in the files: each infected file, what could not be checked, and how many files
    /// were looked at.
    /// </summary>
    /// <param name="output">
    /// Where to write.
    /// </param>
    /// <param name="result">
    /// The result to describe.
    /// </param>
    public static void WriteFiles(TextWriter output, DiskScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        if (result.SecondOpinion is not null)
        {
            output.WriteLine(Indent + "Remark      : the Amiga virus library calls this boot block \"" + result.SecondOpinion + "\"");
        }

        if (result.Files is null)
        {
            output.WriteLine(Indent + "Files       : " + result.FilesNote);
            WritePages(output, result);
            return;
        }

        FileScanResult files = result.Files;
        output.WriteLine(Indent + "Files       : " + Count(files.FilesChecked, "file", "files") + " checked, "
            + (files.Infected.Count == 0 ? "no virus found" : Count(files.Infected.Count, "file has", "files have") + " a virus")
            + (files.Damaged.Count == 0 ? string.Empty : ", " + files.Damaged.Count.ToString("N0", CultureInfo.InvariantCulture) + " damaged")
            + (files.NotChecked.Count == 0 ? string.Empty : ", " + files.NotChecked.Count.ToString("N0", CultureInfo.InvariantCulture) + " not checked"));

        for (int i = 0; i < files.Infected.Count; i++)
        {
            InfectedFile file = files.Infected[i];
            output.WriteLine(Indent + "INFECTED    : " + file.ShownPath + " (" + file.Size.ToString("N0", CultureInfo.InvariantCulture) + " bytes): "
                + file.Check.Name + ", " + KindWord(file.Check.Kind));
        }

        if (result.IsArchive && files.Infected.Count > 0)
        {
            output.WriteLine(Indent + "Note        : an archive is only read. Leave out or replace the infected files after unpacking it, or delete the archive.");
        }

        WritePages(output, result);

        for (int i = 0; files.Suspicious > 0 && i < files.All.Count; i++)
        {
            if (files.All[i].State == ScannedFileState.Suspicious)
            {
                output.WriteLine(Indent + "Suspicious  : " + Visible(files.All[i].Path) + ": " + files.All[i].Detail);
            }
        }

        if (files.Scrambled > 0)
        {
            output.WriteLine(Indent + "Scrambled   : " + Count(files.Scrambled, "file is", "files are")
                + " scrambled by the Saddam virus and cannot be read on an Amiga without it. Unscrambled in memory and checked; the disk is not changed.");
            WriteScrambled(output, files);
        }

        WriteSome(output, "Damaged     : ", files.Damaged);
        WriteSome(output, "Not checked : ", files.NotChecked);

        if (files.Opened > 0)
        {
            output.WriteLine(Indent + "Opened      : " + Count(files.Opened, "archive or disk image", "archives and disk images") + " among the files; what is in them was checked too");
        }

        if (files.Unpacked > 0)
        {
            output.WriteLine(Indent + "Unpacked    : " + Count(files.Unpacked, "file is", "files are") + " packed by PowerPacker or Rob Northen's program; unpacked in memory and checked");
        }

        if (files.Packed > 0)
        {
            output.WriteLine(Indent + "Note        : " + Count(files.Packed, "file is packed", "files are packed")
                + " in a way that cannot be opened. A virus inside a packed file is not found.");
        }
    }

    /// <summary>
    /// Writes everything about one disk: the verdict, the files, and for a floppy the boot block with a hex dump.
    /// </summary>
    /// <param name="output">
    /// Where to write.
    /// </param>
    /// <param name="result">
    /// The result to describe.
    /// </param>
    public static void WriteFull(TextWriter output, DiskScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        output.WriteLine(VerdictWord(result) + ": " + Title(result));
        output.WriteLine(result.Path);
        output.WriteLine();
        WriteFiles(output, result);
        if (result.Boot is not null)
        {
            ScanReport.WriteDetail(output, result.Boot, verbose: true);
            ScanReport.WriteTextsAndDump(output, result.Boot);
        }
    }

    /// <summary>
    /// Writes the invisible characters of a text as codes, for example <c>\A0</c>.
    /// </summary>
    /// <remarks>
    /// The Butonic virus calls its file three times the character $A0, which prints as nothing. And a name
    /// on a disk may hold control characters, which must not reach the terminal: $9B starts a command there.
    /// </remarks>
    /// <param name="text">
    /// A text with names from an Amiga disk in it.
    /// </param>
    /// <returns>
    /// The same text with every control character and every $A0 as a backslash and two hexadecimal digits.
    /// </returns>
    public static string Visible(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        StringBuilder? shown = null;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            bool invisible = char.IsControl(c) || c == '\u00A0';
            if (invisible && shown is null)
            {
                shown = new StringBuilder(text, 0, i, text.Length + 16);
            }

            if (invisible)
            {
                shown!.Append('\\').Append(((int)c).ToString("X2", CultureInfo.InvariantCulture));
            }
            else
            {
                shown?.Append(c);
            }
        }

        return shown?.ToString() ?? text;
    }

    /// <summary>
    /// Says in words how a file is infected.
    /// </summary>
    /// <param name="kind">
    /// What the library answered.
    /// </param>
    /// <returns>
    /// A short phrase.
    /// </returns>
    public static string KindWord(AmigaFileKind kind) => kind switch
    {
        AmigaFileKind.LinkVirus => "a virus attached to this program",
        AmigaFileKind.FileVirus => "the whole program is a virus or trojan",
        AmigaFileKind.DataVirus => "a virus in a file that is not a program",
        AmigaFileKind.BootBlockVirus => "a virus in the boot block of this disk image",
        AmigaFileKind.Program => "a program",
        AmigaFileKind.Data => "not a program",
        AmigaFileKind.Empty => "empty",
        _ => "unknown",
    };

    // Where to read about each virus on the disk.
    private static void WritePages(TextWriter output, DiskScanResult result)
    {
        IReadOnlyList<VirusPage> pages = VirusPages.Of(result);
        for (int i = 0; i < pages.Count; i++)
        {
            output.WriteLine(Indent + "Read about  : " + pages[i].Virus + ": " + pages[i].Address + (pages[i].IsOwnPage ? string.Empty : " (index)"));
        }
    }

    private static void WriteSome(TextWriter output, string heading, IReadOnlyList<string> lines)
    {
        int shown = Math.Min(lines.Count, MostNotChecked);
        for (int i = 0; i < shown; i++)
        {
            output.WriteLine(Indent + heading + Visible(lines[i]));
        }

        if (shown < lines.Count)
        {
            output.WriteLine(Indent + heading + "... and " + (lines.Count - shown).ToString("N0", CultureInfo.InvariantCulture) + " more");
        }
    }

    private static void WriteScrambled(TextWriter output, FileScanResult files)
    {
        int shown = 0;
        for (int i = 0; i < files.All.Count && shown < MostNotChecked; i++)
        {
            if (files.All[i].IsScrambled)
            {
                output.WriteLine(Indent + "Scrambled   : " + Visible(files.All[i].Path));
                shown++;
            }
        }

        if (shown < files.Scrambled)
        {
            output.WriteLine(Indent + "Scrambled   : ... and " + (files.Scrambled - shown).ToString("N0", CultureInfo.InvariantCulture) + " more");
        }
    }

    private static bool HasSeveralNames(FileScanResult files)
    {
        for (int i = 1; i < files.Infected.Count; i++)
        {
            if (files.Infected[i].Check.Name != files.Infected[0].Check.Name)
            {
                return true;
            }
        }

        return false;
    }

    private static string Count(int number, string one, string many)
        => number.ToString("N0", CultureInfo.InvariantCulture) + " " + (number == 1 ? one : many);
}
