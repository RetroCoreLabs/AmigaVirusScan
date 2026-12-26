//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Xml;

namespace AmigaVirusScan.Core;

/// <summary>
/// How the database recognised a boot block.
/// </summary>
public enum MatchMethod
{
    /// <summary>
    /// The CRC-32 of the whole block matched a stored CRC: this exact boot block is known.
    /// </summary>
    Crc32 = 0,

    /// <summary>
    /// A stored run of bytes was found somewhere in the block.
    /// </summary>
    ByteSequence,

    /// <summary>
    /// All seven stored (offset, value) pairs matched the block.
    /// </summary>
    OffsetValuePairs,

    /// <summary>
    /// A stored run of bytes was found after undoing the one-byte XOR scrambling that the Lamer
    /// Exterminator family uses.
    /// </summary>
    DecodedByteSequence,
}

/// <summary>
/// One boot block the database knows by name.
/// </summary>
public sealed class KnownBootBlock
{
    /// <summary>
    /// The class code the database uses for viruses.
    /// </summary>
    public const string VirusClassCode = "v";

    internal KnownBootBlock(string name, string classCode, string className, string notes, string kickstart)
    {
        Name = name;
        ClassCode = classCode;
        ClassName = className;
        Notes = notes;
        Kickstart = kickstart;
    }

    /// <summary>
    /// The boot block's name, e.g. <c>SCA Virus</c> or <c>X-Copy Bootblock</c>.
    /// </summary>
    public string Name { get; }

    /// <summary>
    /// The short class code from the database, e.g. <c>v</c>, <c>u</c>, <c>bl</c>.
    /// </summary>
    public string ClassCode { get; }

    /// <summary>
    /// The class in words, e.g. <c>Virus</c>, <c>Utility</c>, <c>Boot loader</c>.
    /// </summary>
    public string ClassName { get; }

    /// <summary>
    /// The database's notes on this boot block; may be empty.
    /// </summary>
    public string Notes { get; }

    /// <summary>
    /// The Kickstart version the database says the boot block needs; may be empty.
    /// </summary>
    public string Kickstart { get; }

    /// <summary>
    /// <see langword="true"/> when the database classes this boot block as a virus.
    /// </summary>
    public bool IsVirus => string.Equals(ClassCode, VirusClassCode, StringComparison.Ordinal);

    /// <summary>
    /// The CRC-32 values this entry is known by; empty when it has none.
    /// </summary>
    internal uint[] Crcs { get; init; } = [];

    /// <summary>
    /// The seven offsets of the (offset, value) pairs, or <see langword="null"/>.
    /// </summary>
    internal int[]? PairOffsets { get; init; }

    /// <summary>
    /// The seven values of the (offset, value) pairs, or <see langword="null"/>.
    /// </summary>
    internal byte[]? PairValues { get; init; }

    /// <summary>
    /// The run of bytes to look for anywhere in the block, or <see langword="null"/>.
    /// </summary>
    internal byte[]? Sequence { get; init; }
}

/// <summary>
/// A boot block the database recognised, and how.
/// </summary>
/// <param name="Entry">
/// The known boot block.
/// </param>
/// <param name="Method">
/// Which of the matching methods found it.
/// </param>
public readonly record struct DatabaseMatch(KnownBootBlock Entry, MatchMethod Method);

/// <summary>
/// The list of known Amiga boot blocks, and the matching that names a boot block with it.
/// </summary>
/// <remarks>
/// <para>
/// The data is the database of the program Amiga Bootblock Reader 6.0 by Jason and Jordan Smith
/// (github.com/jasonthesmith79/AmigaBootBlockReader): <c>brainfile.xml</c> (boot blocks known by
/// CRC and by seven byte positions), <c>searchbrain.xml</c> (boot blocks known by a run of bytes)
/// and <c>catlist.xml</c> (the class names). The files are built into this library unchanged.
/// </para>
/// <para>
/// Matching follows that program, read from its source (Main.vb), in the same order:
/// </para>
///  - 1. CRC-32. A copy of the block is made, byte 3 (the file system flags) is set to 0 and the boot
///    checksum at offset 4 is worked out again for that copy; the CRC-32 of those 1024 bytes is looked up.
///    Zeroing byte 3 means one entry covers the same boot code on an Old File System and a Fast File System
///    disk.
///  - 2. Byte sequence. Each stored run of bytes (base64 in the file) is searched for anywhere in the
///    unchanged block; the first entry found wins.
///  - 3. Seven pairs. Each entry holds seven (offset, value) pairs, offsets counted from 0; all seven bytes
///    must match. An entry containing the pair (0, 0) is switched off.
///  - 4. Lamer Exterminator second pass. When the name found is "Lamer Exterminator 9 Virus" or "Lamer
///    Exterminator 5 Virus", the block is XOR-decoded from offset 7 on, with the key byte taken from offset
///    1020 (version 9) or 1021 (version 5), and the byte sequences are searched again in the decoded block.
///    A hit names the exact clone.
/// <para>
/// Measured against the 3,564 sample boot blocks in that repository, this matching names 3,386.
/// </para>
/// </remarks>
public sealed class BootBlockDatabase
{
    /// <summary>
    /// The entry name that triggers the XOR second pass with the key at offset 1020.
    /// </summary>
    private const string LamerExterminator9Name = "Lamer Exterminator 9 Virus";

    /// <summary>
    /// The entry name that triggers the XOR second pass with the key at offset 1021.
    /// </summary>
    private const string LamerExterminator5Name = "Lamer Exterminator 5 Virus";

    /// <summary>
    /// Number of (offset, value) pairs in a pair entry.
    /// </summary>
    private const int PairCount = 7;

    /// <summary>
    /// The built-in database, loaded on first use and then kept.
    /// </summary>
    private static readonly Lazy<BootBlockDatabase> s_embedded = new(LoadEmbeddedCore);

    private readonly Dictionary<uint, KnownBootBlock> _byCrc = [];
    private readonly List<KnownBootBlock> _pairEntries = [];
    private readonly List<KnownBootBlock> _sequenceEntries = [];
    private readonly List<KnownBootBlock> _all = [];

    static BootBlockDatabase()
    {
        // The database files are Windows-1252 text. .NET only knows that code page after this
        // provider is registered; registering twice does no harm.
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    private BootBlockDatabase()
    {
    }

    /// <summary>
    /// Every entry of the database, in file order (main list first, then the byte sequence list).
    /// </summary>
    public IReadOnlyList<KnownBootBlock> Entries => _all;

    /// <summary>
    /// Number of entries.
    /// </summary>
    public int EntryCount => _all.Count;

    /// <summary>
    /// Number of entries classed as a virus.
    /// </summary>
    public int VirusCount { get; private set; }

    /// <summary>
    /// Returns the database that is built into this library.
    /// </summary>
    /// <returns>
    /// The built-in database; the same object on every call.
    /// </returns>
    public static BootBlockDatabase LoadEmbedded() => s_embedded.Value;

    /// <summary>
    /// Loads a database from the three files of Amiga Bootblock Reader.
    /// </summary>
    /// <param name="brainFile">
    /// The content of <c>brainfile.xml</c>.
    /// </param>
    /// <param name="searchFile">
    /// The content of <c>searchbrain.xml</c>, or <see langword="null"/> for none.
    /// </param>
    /// <param name="categoryFile">
    /// The content of <c>catlist.xml</c>, or <see langword="null"/> to show class codes as they are.
    /// </param>
    /// <returns>
    /// The loaded database.
    /// </returns>
    /// <exception cref="XmlException">
    /// A file is not well-formed XML.
    /// </exception>
    public static BootBlockDatabase Load(Stream brainFile, Stream? searchFile, Stream? categoryFile)
    {
        ArgumentNullException.ThrowIfNull(brainFile);

        Dictionary<string, string> classNames = categoryFile is null ? [] : ReadCategories(categoryFile);
        BootBlockDatabase database = new();

        List<Dictionary<string, string>> records = ReadRecords(brainFile);
        for (int i = 0; i < records.Count; i++)
        {
            database.AddMainRecord(records[i], classNames);
        }

        if (searchFile is not null)
        {
            records = ReadRecords(searchFile);
            for (int i = 0; i < records.Count; i++)
            {
                database.AddSearchRecord(records[i], classNames);
            }
        }

        return database;
    }

    /// <summary>
    /// Computes the CRC-32 the database stores for a boot block: byte 3 set to 0, the boot
    /// checksum worked out again, then the common CRC-32 of the 1024 bytes.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block; not changed.
    /// </param>
    /// <returns>
    /// The CRC-32 to look up.
    /// </returns>
    public static uint ComputeDatabaseCrc(ReadOnlySpan<byte> block)
    {
        Span<byte> copy = stackalloc byte[BootBlock.Size];
        block.CopyTo(copy);
        copy[BootBlock.FlagsOffset] = 0;
        BootBlock.WriteChecksum(copy);
        return Crc32.Compute(copy);
    }

    /// <summary>
    /// Names a boot block, if the database knows it.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes of the boot block.
    /// </param>
    /// <returns>
    /// The match, or <see langword="null"/> when the boot block is not in the database.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="block"/> is not exactly 1024 bytes.
    /// </exception>
    public DatabaseMatch? Identify(ReadOnlySpan<byte> block)
    {
        if (block.Length != BootBlock.Size)
        {
            throw new ArgumentException("A boot block is exactly 1024 bytes.", nameof(block));
        }

        DatabaseMatch? match = IdentifyOnce(block);
        if (match is null)
        {
            return null;
        }

        // Second pass for the two Lamer Exterminator versions whose clones differ only in the
        // scrambled part. The key byte sits near the end of the block.
        string name = match.Value.Entry.Name;
        int keyOffset = string.Equals(name, LamerExterminator9Name, StringComparison.Ordinal) ? BootBlock.Size - 4
            : string.Equals(name, LamerExterminator5Name, StringComparison.Ordinal) ? BootBlock.Size - 3
            : -1;
        if (keyOffset >= 0)
        {
            Span<byte> decoded = stackalloc byte[BootBlock.Size];
            block.CopyTo(decoded);
            byte key = block[keyOffset];

            // Offsets 0..6 are left as they are, exactly as the original program does.
            for (int i = 7; i < decoded.Length; i++)
            {
                decoded[i] ^= key;
            }

            KnownBootBlock? clone = FindSequence(decoded);
            if (clone is not null)
            {
                return new DatabaseMatch(clone, MatchMethod.DecodedByteSequence);
            }
        }

        return match;
    }

    /// <summary>
    /// Runs the three matching methods in order, without the second pass.
    /// </summary>
    private DatabaseMatch? IdentifyOnce(ReadOnlySpan<byte> block)
    {
        if (_byCrc.TryGetValue(ComputeDatabaseCrc(block), out KnownBootBlock? byCrc))
        {
            return new DatabaseMatch(byCrc, MatchMethod.Crc32);
        }

        KnownBootBlock? bySequence = FindSequence(block);
        if (bySequence is not null)
        {
            return new DatabaseMatch(bySequence, MatchMethod.ByteSequence);
        }

        for (int i = 0; i < _pairEntries.Count; i++)
        {
            KnownBootBlock entry = _pairEntries[i];
            int[] offsets = entry.PairOffsets!;
            byte[] values = entry.PairValues!;
            bool all = true;
            for (int pair = 0; pair < PairCount; pair++)
            {
                if (block[offsets[pair]] != values[pair])
                {
                    all = false;
                    break;
                }
            }

            if (all)
            {
                return new DatabaseMatch(entry, MatchMethod.OffsetValuePairs);
            }
        }

        return null;
    }

    /// <summary>
    /// Returns the first byte sequence entry whose bytes occur in the block.
    /// </summary>
    private KnownBootBlock? FindSequence(ReadOnlySpan<byte> block)
    {
        for (int i = 0; i < _sequenceEntries.Count; i++)
        {
            if (block.IndexOf(_sequenceEntries[i].Sequence!) >= 0)
            {
                return _sequenceEntries[i];
            }
        }

        return null;
    }

    /// <summary>
    /// Adds one record of brainfile.xml: CRCs, seven pairs, or both.
    /// </summary>
    private void AddMainRecord(Dictionary<string, string> record, Dictionary<string, string> classNames)
    {
        string name = Field(record, "Name");

        // The original program skips records that were emptied or marked deleted.
        if (name.Length == 0 || string.Equals(name, "DELETED", StringComparison.Ordinal))
        {
            return;
        }

        uint[] crcs = ParseCrcs(Field(record, "CRC"));
        bool hasPairs = TryParsePairs(Field(record, "Recog"), out int[]? offsets, out byte[]? values);

        KnownBootBlock entry = NewEntry(record, name, classNames, crcs, offsets, values, sequence: null);
        Register(entry);

        for (int i = 0; i < crcs.Length; i++)
        {
            // The first record that names a CRC keeps it, as in the original program, which stops
            // at the first record whose list holds the CRC.
            _byCrc.TryAdd(crcs[i], entry);
        }

        if (hasPairs)
        {
            _pairEntries.Add(entry);
        }
    }

    /// <summary>
    /// Adds one record of searchbrain.xml: a base64 run of bytes.
    /// </summary>
    private void AddSearchRecord(Dictionary<string, string> record, Dictionary<string, string> classNames)
    {
        string name = Field(record, "Name");
        if (name.Length == 0)
        {
            return;
        }

        byte[] sequence;
        try
        {
            sequence = Convert.FromBase64String(Field(record, "Recog"));
        }
        catch (FormatException)
        {
            // A record whose byte run cannot be decoded can never match anything; it is left out
            // of matching. Nothing is guessed in its place.
            return;
        }

        if (sequence.Length == 0)
        {
            return;
        }

        KnownBootBlock entry = NewEntry(record, name, classNames, crcs: [], offsets: null, values: null, sequence);
        Register(entry);
        _sequenceEntries.Add(entry);
    }

    /// <summary>
    /// Adds an entry to the full list and counts it when it is a virus.
    /// </summary>
    private void Register(KnownBootBlock entry)
    {
        _all.Add(entry);
        if (entry.IsVirus)
        {
            VirusCount++;
        }
    }

    /// <summary>
    /// Builds an entry from a record's text fields and its parsed matching data.
    /// </summary>
    private static KnownBootBlock NewEntry(
        Dictionary<string, string> record,
        string name,
        Dictionary<string, string> classNames,
        uint[] crcs,
        int[]? offsets,
        byte[]? values,
        byte[]? sequence)
    {
        string classCode = Field(record, "Class");
        string className = classNames.TryGetValue(classCode, out string? known) ? known : classCode;
        return new KnownBootBlock(name, classCode, className, Field(record, "Notes"), Field(record, "KS"))
        {
            Crcs = crcs,
            PairOffsets = offsets,
            PairValues = values,
            Sequence = sequence,
        };
    }

    /// <summary>
    /// Returns a field of a record with the white space around it removed, or an empty string.
    /// </summary>
    private static string Field(Dictionary<string, string> record, string name) =>
        record.TryGetValue(name, out string? value) ? value.Trim() : string.Empty;

    /// <summary>
    /// Parses the CRC field: hex values separated by commas. The file writes them without leading
    /// zeros, and writes "---" for "none".
    /// </summary>
    private static uint[] ParseCrcs(string text)
    {
        if (text.Length == 0)
        {
            return [];
        }

        List<uint> crcs = [];
        ReadOnlySpan<char> rest = text;
        while (!rest.IsEmpty)
        {
            int comma = rest.IndexOf(',');
            ReadOnlySpan<char> part = (comma < 0 ? rest : rest.Slice(0, comma)).Trim();
            rest = comma < 0 ? [] : rest.Slice(comma + 1);

            if (uint.TryParse(part, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint crc))
            {
                crcs.Add(crc);
            }
        }

        return crcs.ToArray();
    }

    /// <summary>
    /// Parses the Recog field of brainfile.xml: fourteen decimal numbers, offset and value seven
    /// times over. Returns <see langword="false"/> for an empty field, a damaged one (seven records
    /// in the file hold only a quote character), an offset outside the block, or the (0, 0) pair
    /// that switches an entry off.
    /// </summary>
    private static bool TryParsePairs(string text, out int[]? offsets, out byte[]? values)
    {
        offsets = null;
        values = null;
        if (text.Length == 0)
        {
            return false;
        }

        Span<int> numbers = stackalloc int[PairCount * 2];
        int count = 0;
        ReadOnlySpan<char> rest = text;
        while (!rest.IsEmpty && count < numbers.Length)
        {
            int comma = rest.IndexOf(',');
            ReadOnlySpan<char> part = (comma < 0 ? rest : rest.Slice(0, comma)).Trim();
            rest = comma < 0 ? [] : rest.Slice(comma + 1);

            if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out int number))
            {
                return false;
            }

            numbers[count++] = number;
        }

        if (count < numbers.Length)
        {
            return false;
        }

        int[] parsedOffsets = new int[PairCount];
        byte[] parsedValues = new byte[PairCount];
        for (int pair = 0; pair < PairCount; pair++)
        {
            int offset = numbers[pair * 2];
            int value = numbers[pair * 2 + 1];
            if (offset >= BootBlock.Size || value > 255 || (offset == 0 && value == 0))
            {
                return false;
            }

            parsedOffsets[pair] = offset;
            parsedValues[pair] = (byte)value;
        }

        offsets = parsedOffsets;
        values = parsedValues;
        return true;
    }

    /// <summary>
    /// Reads every <c>Bootblock</c> record of a database file into a name-to-text table per record.
    /// </summary>
    private static List<Dictionary<string, string>> ReadRecords(Stream file)
    {
        List<Dictionary<string, string>> records = [];
        using XmlReader reader = XmlReader.Create(file, new XmlReaderSettings { IgnoreComments = true, IgnoreWhitespace = true });

        Dictionary<string, string>? current = null;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                if (reader.Depth == 1 && string.Equals(reader.Name, "Bootblock", StringComparison.Ordinal))
                {
                    current = new Dictionary<string, string>(8, StringComparer.Ordinal);
                    records.Add(current);
                }
                else if (reader.Depth == 2 && current is not null)
                {
                    string name = reader.Name;

                    // ReadElementContentAsString moves past the end tag, onto the next node. That
                    // node must not be skipped by the loop's own Read, so handle it right here.
                    string value = reader.IsEmptyElement ? string.Empty : ReadText(reader);
                    current[name] = value;
                }
            }
        }

        return records;
    }

    /// <summary>
    /// Reads the text inside the current element and leaves the reader ON its end tag.
    /// </summary>
    private static string ReadText(XmlReader reader)
    {
        StringBuilder text = new();
        int depth = reader.Depth;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
            {
                break;
            }

            if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace or XmlNodeType.Whitespace)
            {
                text.Append(reader.Value);
            }
        }

        return text.ToString();
    }

    /// <summary>
    /// Reads catlist.xml: the class codes (abbrev) and their names.
    /// </summary>
    private static Dictionary<string, string> ReadCategories(Stream file)
    {
        Dictionary<string, string> names = new(StringComparer.Ordinal);
        using XmlReader reader = XmlReader.Create(file, new XmlReaderSettings { IgnoreComments = true, IgnoreWhitespace = true });

        string? name = null;
        string? code = null;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.Element && reader.Depth == 1)
            {
                name = null;
                code = null;
            }
            else if (reader.NodeType == XmlNodeType.Element && reader.Depth == 2)
            {
                string element = reader.Name;
                string value = reader.IsEmptyElement ? string.Empty : ReadText(reader).Trim();
                if (string.Equals(element, "Name", StringComparison.Ordinal))
                {
                    name = value;
                }
                else if (string.Equals(element, "abbrev", StringComparison.Ordinal))
                {
                    code = value;
                }

                if (name is not null && code is not null && code.Length > 0)
                {
                    names[code] = name;
                }
            }
        }

        return names;
    }

    /// <summary>
    /// Opens the three embedded files and loads them.
    /// </summary>
    private static BootBlockDatabase LoadEmbeddedCore()
    {
        Assembly assembly = typeof(BootBlockDatabase).Assembly;
        using Stream brain = OpenResource(assembly, "AmigaVirusScan.Core.Database.brainfile.xml");
        using Stream search = OpenResource(assembly, "AmigaVirusScan.Core.Database.searchbrain.xml");
        using Stream categories = OpenResource(assembly, "AmigaVirusScan.Core.Database.catlist.xml");
        return Load(brain, search, categories);
    }

    /// <summary>
    /// Opens an embedded file, and says which one is missing when the build left it out.
    /// </summary>
    private static Stream OpenResource(Assembly assembly, string name) =>
        assembly.GetManifestResourceStream(name)
        ?? throw new InvalidOperationException("The built-in database file " + name + " is missing from the library.");
}
