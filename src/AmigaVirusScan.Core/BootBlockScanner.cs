//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;

namespace AmigaVirusScan.Core;

/// <summary>
/// The judgement on one disk's boot block. Ordered from harmless to harmful.
/// </summary>
public enum ScanVerdict
{
    /// <summary>
    /// One of Commodore's standard boot blocks, byte for byte. Nothing else can be in it.
    /// </summary>
    Clean = 0,

    /// <summary>
    /// The Kickstart ROM will not run this boot block (no boot code, wrong checksum, or not AmigaDOS).
    /// </summary>
    NotBootable,

    /// <summary>
    /// A boot block the database knows by name and does not class as a virus (a game loader, an intro, a utility...).
    /// </summary>
    KnownHarmless,

    /// <summary>
    /// Boot code that is not in the database and shows no virus behaviour. Probably a game or demo loader.
    /// </summary>
    Unknown,

    /// <summary>
    /// Boot code that is not in the database but does both things a virus must do: survive a reset and change disks.
    /// </summary>
    Suspicious,

    /// <summary>
    /// A boot block the database knows by name as a virus.
    /// </summary>
    Virus,
}

/// <summary>
/// Everything the scanner found out about one disk image.
/// </summary>
public sealed class ScanResult
{
    internal ScanResult(
        string path,
        ScanVerdict verdict,
        string title,
        string explanation,
        AdfImage image,
        StandardBootKind standardKind,
        DatabaseMatch? match,
        BootCodeAnalysis analysis,
        int[] lamerDamagedBlocks,
        string[] warnings)
    {
        Path = path;
        Verdict = verdict;
        Title = title;
        Explanation = explanation;
        DiskKind = image.Kind;
        Container = image.Container;
        ImageLength = image.Length;
        BootBlockBytes = image.BootBlockBytes.ToArray();
        DiskType = BootBlock.DescribeDiskType(BootBlockBytes);
        HasDosSignature = BootBlock.HasDosSignature(BootBlockBytes);
        StoredChecksum = BootBlock.ReadStoredChecksum(BootBlockBytes);
        ComputedChecksum = BootBlock.ComputeChecksum(BootBlockBytes);
        ChecksumValid = BootBlock.HasValidChecksum(BootBlockBytes);
        DatabaseCrc = BootBlockDatabase.ComputeDatabaseCrc(BootBlockBytes);
        StandardKind = standardKind;
        Match = match;
        Analysis = analysis;
        LamerDamagedBlocks = lamerDamagedBlocks;
        Warnings = warnings;
    }

    /// <summary>
    /// The image file.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// The judgement.
    /// </summary>
    public ScanVerdict Verdict { get; }

    /// <summary>
    /// A short name for what was found, e.g. <c>SCA Virus</c> or <c>Standard boot block (Kickstart 1.x)</c>.
    /// </summary>
    public string Title { get; }

    /// <summary>
    /// One or two sentences that say why the verdict is what it is.
    /// </summary>
    public string Explanation { get; }

    /// <summary>
    /// Which kind of floppy the image holds.
    /// </summary>
    public AdfDiskKind DiskKind { get; }

    /// <summary>
    /// How the image is stored in its file.
    /// </summary>
    public AdfContainer Container { get; }

    /// <summary>
    /// Size of the disk image in bytes.
    /// </summary>
    public int ImageLength { get; }

    /// <summary>
    /// A copy of the 1024 bytes of the boot block.
    /// </summary>
    public byte[] BootBlockBytes { get; }

    /// <summary>
    /// The first four bytes in words.
    /// </summary>
    public string DiskType { get; }

    /// <summary>
    /// <see langword="true"/> when the block starts with <c>DOS</c>.
    /// </summary>
    public bool HasDosSignature { get; }

    /// <summary>
    /// The checksum stored at offset 4.
    /// </summary>
    public uint StoredChecksum { get; }

    /// <summary>
    /// The checksum that would make the block valid.
    /// </summary>
    public uint ComputedChecksum { get; }

    /// <summary>
    /// <see langword="true"/> when the stored checksum is right.
    /// </summary>
    public bool ChecksumValid { get; }

    /// <summary>
    /// <see langword="true"/> when the Kickstart ROM would run this boot block.
    /// </summary>
    public bool Bootable => HasDosSignature && ChecksumValid;

    /// <summary>
    /// The CRC-32 the database knows this boot block by (byte 3 zeroed, checksum redone).
    /// </summary>
    public uint DatabaseCrc { get; }

    /// <summary>
    /// Which standard boot code the block carries, if any.
    /// </summary>
    public StandardBootKind StandardKind { get; }

    /// <summary>
    /// The database entry that matched, or <see langword="null"/>.
    /// </summary>
    public DatabaseMatch? Match { get; }

    /// <summary>
    /// What the boot code was seen to do.
    /// </summary>
    public BootCodeAnalysis Analysis { get; }

    /// <summary>
    /// Block numbers that the Lamer Exterminator virus has overwritten with its name. The content
    /// of those blocks is lost; the list is empty on a healthy disk.
    /// </summary>
    public IReadOnlyList<int> LamerDamagedBlocks { get; }

    /// <summary>
    /// Things about the image file worth telling the user (odd size, compressed...).
    /// </summary>
    public IReadOnlyList<string> Warnings { get; }

    /// <summary>
    /// <see langword="true"/> when the boot block should be replaced: a virus or suspicious code.
    /// </summary>
    public bool NeedsRepair => Verdict is ScanVerdict.Virus or ScanVerdict.Suspicious;
}

/// <summary>
/// Judges the boot block of a disk image.
/// </summary>
/// <remarks>
/// <para>The checks run in this order, and the first that applies decides the verdict:</para>
///  - 1. Standard boot block. An exact compare with Commodore's two boot codes
///    (<see cref="StandardBootBlocks.Identify"/>). With a right checksum: <see cref="ScanVerdict.Clean"/>.
///  - 2. No boot code. Every byte from offset 12 is zero: <see cref="ScanVerdict.NotBootable"/>.
///  - 3. Database. <see cref="BootBlockDatabase.Identify"/>. Class "v" gives
///    <see cref="ScanVerdict.Virus"/>, any other class <see cref="ScanVerdict.KnownHarmless"/>.
///  - 4. Bootable at all? Without the DOS signature or with a wrong checksum the ROM never runs the code:
///    <see cref="ScanVerdict.NotBootable"/>.
///  - 5. Behaviour. <see cref="BootCodeAnalyzer.Analyze"/>. Code that both survives a reset and can change
///    disks gives <see cref="ScanVerdict.Suspicious"/>; anything else <see cref="ScanVerdict.Unknown"/>.
/// <para>
/// Separately from the verdict, every block of the image is checked for the text the Lamer
/// Exterminator virus writes over data blocks.
/// </para>
/// </remarks>
public sealed class BootBlockScanner
{
    /// <summary>
    /// The three texts that the Lamer Exterminator variants fill a destroyed block with, as its
    /// first 16 bytes. Taken from the adfchk program's virus data (adfvdata.h: LAMERV_STR1..3);
    /// Wikipedia's virus comparison table describes the same damage ("fills random sector with
    /// LAMER").
    /// </summary>
    private static readonly byte[][] s_lamerFillTexts =
    [
        "Lamer!Lamer!Lame"u8.ToArray(),
        "LAMER!LAMER!LAME"u8.ToArray(),
        "LAMER!!!LAMER!!!"u8.ToArray(),
    ];

    private readonly BootBlockDatabase _database;

    /// <summary>
    /// Creates a scanner that uses the built-in database.
    /// </summary>
    public BootBlockScanner()
        : this(BootBlockDatabase.LoadEmbedded())
    {
    }

    /// <summary>
    /// Creates a scanner that uses the given database.
    /// </summary>
    /// <param name="database">
    /// The list of known boot blocks.
    /// </param>
    public BootBlockScanner(BootBlockDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        _database = database;
    }

    /// <summary>
    /// The database this scanner names boot blocks with.
    /// </summary>
    public BootBlockDatabase Database => _database;

    /// <summary>
    /// Loads an image file and judges its boot block.
    /// </summary>
    /// <param name="path">
    /// The image file.
    /// </param>
    /// <returns>
    /// The scan result.
    /// </returns>
    /// <exception cref="AdfFormatException">
    /// The file is not a disk image this tool reads.
    /// </exception>
    /// <exception cref="System.IO.IOException">
    /// The file could not be read.
    /// </exception>
    public ScanResult ScanFile(string path) => Scan(AdfImage.Load(path));

    /// <summary>
    /// Judges the boot block of a loaded image.
    /// </summary>
    /// <param name="image">
    /// The image.
    /// </param>
    /// <returns>
    /// The scan result.
    /// </returns>
    public ScanResult Scan(AdfImage image)
    {
        ArgumentNullException.ThrowIfNull(image);

        ReadOnlySpan<byte> block = image.BootBlockBytes;
        bool hasDos = BootBlock.HasDosSignature(block);
        bool checksumValid = BootBlock.HasValidChecksum(block);
        bool bootable = hasDos && checksumValid;

        StandardBootKind standard = StandardBootBlocks.Identify(block);
        DatabaseMatch? match = null;
        BootCodeAnalysis analysis = BootCodeAnalyzer.Analyze(block);

        ScanVerdict verdict;
        string title;
        string explanation;

        if (standard != StandardBootKind.None)
        {
            string version = standard == StandardBootKind.Kickstart1x ? "Kickstart 1.x" : "Kickstart 2.0 or later";
            if (checksumValid)
            {
                verdict = ScanVerdict.Clean;
                title = "Standard boot block (" + version + ")";
                explanation = "The boot code is Commodore's standard code, byte for byte, with nothing after it.";
            }
            else
            {
                verdict = ScanVerdict.NotBootable;
                title = "Standard boot block (" + version + "), wrong checksum";
                explanation = "The boot code is Commodore's standard code, but the checksum is wrong, so the Kickstart ROM will not run it.";
            }
        }
        else if (BootBlock.IsCodeEmpty(block))
        {
            verdict = ScanVerdict.NotBootable;
            title = "No boot code";
            explanation = hasDos
                ? "An AmigaDOS disk without boot code: every byte from offset 12 on is zero."
                : "No AmigaDOS signature and no boot code.";
        }
        else
        {
            match = _database.Identify(block);
            if (match is DatabaseMatch known)
            {
                title = known.Entry.Name;
                if (known.Entry.IsVirus)
                {
                    verdict = ScanVerdict.Virus;
                    explanation = "The database names this boot block as a virus (matched by " + DescribeMethod(known.Method) + ")."
                        + (bootable ? string.Empty : " It cannot start from this disk as it is (" + WhyNotBootable(hasDos) + "), but it should still be removed.");
                }
                else
                {
                    verdict = ScanVerdict.KnownHarmless;
                    explanation = "A known boot block of class \"" + known.Entry.ClassName + "\" (matched by " + DescribeMethod(known.Method) + ")."
                        + (bootable ? string.Empty : " It will not start from this disk as it is (" + WhyNotBootable(hasDos) + ").");
                }
            }
            else if (!bootable)
            {
                verdict = ScanVerdict.NotBootable;
                title = hasDos ? "Boot code with a wrong checksum" : "Not an AmigaDOS boot block";
                explanation = "The Kickstart ROM will not run this block (" + WhyNotBootable(hasDos) + "), so nothing in it can start by itself. "
                    + "Disks in a custom format (many games) look like this.";
            }
            else if (analysis.LooksLikeVirus)
            {
                verdict = ScanVerdict.Suspicious;
                title = "Unknown boot code that behaves like a virus";
                explanation = "Not in the database, but the code both arranges to survive a reset and can change disks. "
                    + "Virus killers and some utility boot blocks do the same, so look at the findings before repairing.";
            }
            else
            {
                verdict = ScanVerdict.Unknown;
                title = "Unknown boot code";
                explanation = "Not in the database and not standard. The code does not show both virus behaviours; it is most likely a game, demo or utility loader.";
            }
        }

        return new ScanResult(
            image.Path,
            verdict,
            title,
            explanation,
            image,
            standard,
            match,
            analysis,
            FindLamerDamage(image),
            BuildWarnings(image));
    }

    /// <summary>
    /// Says in words how a database match was made.
    /// </summary>
    /// <param name="method">
    /// The matching method.
    /// </param>
    /// <returns>
    /// A short phrase.
    /// </returns>
    public static string DescribeMethod(MatchMethod method) => method switch
    {
        MatchMethod.Crc32 => "the CRC-32 of the whole block",
        MatchMethod.ByteSequence => "a run of bytes found in the block",
        MatchMethod.OffsetValuePairs => "seven bytes at fixed positions",
        MatchMethod.DecodedByteSequence => "a run of bytes found after XOR-decoding the block",
        _ => method.ToString(),
    };

    /// <summary>
    /// Says why the ROM will not run a block.
    /// </summary>
    private static string WhyNotBootable(bool hasDos) =>
        hasDos ? "the checksum is wrong" : "it does not start with DOS";

    /// <summary>
    /// Finds blocks that Lamer Exterminator has overwritten: their first 16 bytes are one of the
    /// three fill texts. The boot block itself (blocks 0 and 1) is not looked at.
    /// </summary>
    private static int[] FindLamerDamage(AdfImage image)
    {
        List<int>? damaged = null;
        for (int blockNumber = 2; blockNumber < image.BlockCount; blockNumber++)
        {
            ReadOnlySpan<byte> start = image.GetBlock(blockNumber).Slice(0, 16);
            for (int text = 0; text < s_lamerFillTexts.Length; text++)
            {
                if (start.SequenceEqual(s_lamerFillTexts[text]))
                {
                    damaged ??= [];
                    damaged.Add(blockNumber);
                    break;
                }
            }
        }

        return damaged is null ? [] : damaged.ToArray();
    }

    /// <summary>
    /// Collects the notes about the image file itself.
    /// </summary>
    private static string[] BuildWarnings(AdfImage image)
    {
        List<string> warnings = [];
        if (image.Kind == AdfDiskKind.NonStandard && image.Container != AdfContainer.Extended)
        {
            warnings.Add(string.Format(
                CultureInfo.InvariantCulture,
                "The image is {0:N0} bytes. A double density floppy is {1:N0} and a high density one {2:N0}; this is neither.",
                image.Length,
                AdfImage.DoubleDensitySize,
                AdfImage.HighDensitySize));
        }

        if (image.Container == AdfContainer.Gzip)
        {
            warnings.Add("The image is gzip-compressed. It can be scanned, but only plain ADF files are repaired.");
        }

        if (image.Container == AdfContainer.Dms)
        {
            warnings.Add("The image is a packed floppy (.dms). It can be scanned, but only plain ADF files are repaired."
                + (image.Missing.Length == 0 ? string.Empty : " The file does not hold the whole floppy: " + image.Missing));
        }

        if (image.Container == AdfContainer.Extended)
        {
            warnings.Add("This is an extended ADF, the format for copy-protected disks. "
                + (image.TracksInOwnFormat == 0
                    ? "All its tracks are in the Amiga's normal format."
                    : image.TracksInOwnFormat.ToString(CultureInfo.InvariantCulture) + " of its tracks are in a format of the game's own.")
                + " It can be scanned, but it is not repaired.");
        }

        return warnings.ToArray();
    }
}
