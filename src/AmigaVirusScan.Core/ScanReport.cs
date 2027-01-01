//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace AmigaVirusScan.Core;

/// <summary>
/// Turns a <see cref="ScanResult"/> into the text a person reads.
/// </summary>
/// <remarks>
/// The command-line program and the window program both print a result through this class, so the
/// two always say the same thing about a disk, in the same words.
/// </remarks>
public static class ScanReport
{
    /// <summary>
    /// The word for an image that could not be read at all (it has no <see cref="ScanVerdict"/>).
    /// </summary>
    public const string UnreadableWord = "UNREADABLE";

    private const string Indent = "  ";

    /// <summary>
    /// Gives the word shown in front of a result.
    /// </summary>
    /// <param name="verdict">
    /// The verdict.
    /// </param>
    /// <returns>
    /// The word in capitals, for example <c>VIRUS</c>.
    /// </returns>
    public static string VerdictWord(ScanVerdict verdict) => verdict switch
    {
        ScanVerdict.Clean => "CLEAN",
        ScanVerdict.NotBootable => "NOT BOOTABLE",
        ScanVerdict.KnownHarmless => "KNOWN",
        ScanVerdict.Unknown => "UNKNOWN",
        ScanVerdict.Suspicious => "SUSPICIOUS",
        ScanVerdict.Virus => "VIRUS",
        _ => verdict.ToString().ToUpperInvariant(),
    };

    /// <summary>
    /// Gives the kind of floppy in words.
    /// </summary>
    /// <param name="kind">
    /// The kind, decided from the size of the image.
    /// </param>
    /// <returns>
    /// For example <c>double density floppy</c>.
    /// </returns>
    public static string DiskKindWord(AdfDiskKind kind) => kind switch
    {
        AdfDiskKind.DoubleDensity => "double density floppy",
        AdfDiskKind.HighDensity => "high density floppy",
        _ => "not a standard floppy size",
    };

    /// <summary>
    /// Writes the lines under a result: why it got its verdict, what the database says, the
    /// checksum, what the code does, damage found elsewhere on the disk, and notes.
    /// </summary>
    /// <param name="output">
    /// Where to write.
    /// </param>
    /// <param name="result">
    /// The result to describe.
    /// </param>
    /// <param name="verbose">
    /// True writes everything. False leaves out the image, checksum and CRC lines, and lists what
    /// the code does only for a suspicious boot block (where that list IS the reason).
    /// </param>
    public static void WriteDetail(TextWriter output, ScanResult result, bool verbose)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        output.WriteLine(Indent + "Why         : " + result.Explanation);

        if (result.Match is DatabaseMatch match)
        {
            output.WriteLine(Indent + "Database    : " + match.Entry.Name + " [" + match.Entry.ClassName + "]"
                + (match.Entry.Kickstart.Length > 0 ? ", " + match.Entry.Kickstart : string.Empty));
            if (match.Entry.Notes.Length > 0)
            {
                output.WriteLine(Indent + "Notes       : " + match.Entry.Notes.ReplaceLineEndings(" "));
            }
        }

        if (verbose)
        {
            output.WriteLine(Indent + "Image       : " + result.ImageLength.ToString("N0", CultureInfo.InvariantCulture) + " bytes, "
                + DiskKindWord(result.DiskKind) + (result.Container switch { AdfContainer.Gzip => ", gzip-compressed", AdfContainer.Extended => ", from an extended ADF", AdfContainer.Dms => ", from a packed .dms file", _ => string.Empty }));
            output.WriteLine(Indent + "Disk type   : " + result.DiskType);
            output.WriteLine(Indent + "Checksum    : stored $" + result.StoredChecksum.ToString("X8", CultureInfo.InvariantCulture)
                + ", right value $" + result.ComputedChecksum.ToString("X8", CultureInfo.InvariantCulture)
                + (result.ChecksumValid ? " (valid)" : " (WRONG)"));
            output.WriteLine(Indent + "Bootable    : " + (result.Bootable ? "yes, the Kickstart ROM runs this code" : "no"));
            output.WriteLine(Indent + "Block CRC-32: $" + result.DatabaseCrc.ToString("X8", CultureInfo.InvariantCulture)
                + " (flags byte zeroed, checksum redone)");
        }

        if (result.Analysis.Findings.Count > 0 && (verbose || result.Verdict == ScanVerdict.Suspicious))
        {
            output.WriteLine(Indent + "Code does   :");
            for (int i = 0; i < result.Analysis.Findings.Count; i++)
            {
                BootCodeFinding finding = result.Analysis.Findings[i];
                output.WriteLine(Indent + "  at $" + finding.Offset.ToString("X3", CultureInfo.InvariantCulture) + "  " + BootCodeAnalyzer.Describe(finding.Kind));
            }
        }

        if (result.LamerDamagedBlocks.Count > 0)
        {
            output.WriteLine(Indent + "DAMAGE      : " + LamerLine(result));
        }

        for (int i = 0; i < result.Warnings.Count; i++)
        {
            output.WriteLine(Indent + "Note        : " + result.Warnings[i]);
        }
    }

    /// <summary>
    /// Writes everything about one image: the verdict line, all detail lines, the readable texts
    /// found in the boot code, and a hex dump of the 1024 bytes.
    /// </summary>
    /// <param name="output">
    /// Where to write.
    /// </param>
    /// <param name="result">
    /// The result to describe.
    /// </param>
    public static void WriteFull(TextWriter output, ScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        output.WriteLine(VerdictWord(result.Verdict) + ": " + result.Title);
        output.WriteLine(result.Path);
        output.WriteLine();
        WriteDetail(output, result, verbose: true);
        WriteTextsAndDump(output, result);
    }

    /// <summary>
    /// Writes the readable texts found in the boot code (runs of six or more printable characters)
    /// and the hex dump of the boot block.
    /// </summary>
    /// <param name="output">
    /// Where to write.
    /// </param>
    /// <param name="result">
    /// The result whose boot block is dumped.
    /// </param>
    public static void WriteTextsAndDump(TextWriter output, ScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        string texts = HexText.ReadableTexts(result.BootBlockBytes.AsSpan(BootBlock.CodeOffset), 6);
        if (texts.Length > 0)
        {
            output.WriteLine(Indent + "Texts in it : " + texts);
        }

        output.WriteLine();
        output.WriteLine("Boot block (1024 bytes):");
        output.Write(HexText.Dump(result.BootBlockBytes));
    }

    /// <summary>
    /// Builds the sentence about blocks destroyed by the Lamer Exterminator virus.
    /// </summary>
    /// <param name="result">
    /// The result that lists the blocks.
    /// </param>
    /// <returns>
    /// The sentence, naming at most the first twenty block numbers.
    /// </returns>
    public static string LamerLine(ScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        StringBuilder text = new();
        text.Append(result.LamerDamagedBlocks.Count.ToString(CultureInfo.InvariantCulture));
        text.Append(" block(s) were overwritten by the Lamer Exterminator virus and their content is lost: ");
        int shown = Math.Min(result.LamerDamagedBlocks.Count, 20);
        for (int i = 0; i < shown; i++)
        {
            if (i > 0)
            {
                text.Append(", ");
            }

            text.Append(result.LamerDamagedBlocks[i].ToString(CultureInfo.InvariantCulture));
        }

        if (shown < result.LamerDamagedBlocks.Count)
        {
            text.Append(", ...");
        }

        return text.ToString();
    }
}
