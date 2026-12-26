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
using System.Text.Json;
using AmigaVirusScan.Core;

namespace AmigaVirusScan.Cli;

/// <summary>
/// The command-line program: reads the arguments, calls the scanner library, prints the result.
/// </summary>
/// <remarks>
/// Output goes to the two writers given to the constructor, never straight to the console, so the
/// tests can run every command and read what it printed.
/// </remarks>
public sealed class CliApp
{
    /// <summary>
    /// Exit code: no virus and no suspicious boot code was found, and nothing failed.
    /// </summary>
    public const int ExitClean = 0;

    /// <summary>
    /// Exit code: at least one virus or suspicious boot block was found (and not repaired).
    /// </summary>
    public const int ExitFound = 1;

    /// <summary>
    /// Exit code: a wrong command line, or a file that could not be read or written.
    /// </summary>
    public const int ExitError = 2;

    /// <summary>
    /// Environment variable: set to 1 to look into sub-folders, like <c>--recursive</c>.
    /// </summary>
    public const string RecursiveVariable = "AMIGAVIRUSSCAN_RECURSIVE";

    /// <summary>
    /// Environment variable: set to 1 to write no boot block backup, like <c>--no-backup</c>.
    /// </summary>
    public const string NoBackupVariable = "AMIGAVIRUSSCAN_NO_BACKUP";

    private readonly TextWriter _out;
    private readonly TextWriter _error;
    private readonly bool _useColour;

    /// <summary>
    /// Creates the program with the writers its output goes to.
    /// </summary>
    /// <param name="output">
    /// Where results are printed.
    /// </param>
    /// <param name="error">
    /// Where error messages are printed.
    /// </param>
    /// <param name="useColour">
    /// <see langword="true"/> to colour the verdicts. Only right when <paramref name="output"/> is
    /// the real console.
    /// </param>
    public CliApp(TextWriter output, TextWriter error, bool useColour)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        _out = output;
        _error = error;
        _useColour = useColour;
    }

    /// <summary>
    /// Runs one command.
    /// </summary>
    /// <param name="args">
    /// The command line: the command name first, then its arguments.
    /// </param>
    /// <returns>
    /// One of <see cref="ExitClean"/>, <see cref="ExitFound"/>, <see cref="ExitError"/>.
    /// </returns>
    public int Run(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Length == 0)
        {
            PrintHelp();
            return ExitError;
        }

        string command = args[0].ToLowerInvariant();
        ReadOnlySpan<string> rest = args.AsSpan(1);
        try
        {
            switch (command)
            {
                case "scan":
                    return Scan(rest);
                case "info":
                    return Info(rest);
                case "repair":
                    return Repair(rest);
                case "extract":
                    return Extract(rest);
                case "database":
                    return Database(rest);
                case "version":
                case "--version":
                    PrintVersion();
                    return ExitClean;
                case "help":
                case "--help":
                case "-h":
                case "/?":
                    PrintHelp();
                    return ExitClean;
                default:
                    _error.WriteLine("Unknown command \"" + args[0] + "\". Run \"amigavirusscan-cli help\" for the list.");
                    return ExitError;
            }
        }
        catch (UsageException usage)
        {
            _error.WriteLine(usage.Message);
            return ExitError;
        }
    }

    // ---------------------------------------------------------------------------------------
    // scan
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>scan</c> command: judge every image named, one line each.
    /// </summary>
    private int Scan(ReadOnlySpan<string> args)
    {
        bool recursive = IsSwitchedOn(RecursiveVariable);
        bool verbose = false;
        bool json = false;
        bool problemsOnly = false;
        List<string> targets = [];

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--recursive":
                case "-r":
                    recursive = true;
                    break;
                case "--verbose":
                case "-v":
                    verbose = true;
                    break;
                case "--json":
                    json = true;
                    break;
                case "--problems-only":
                case "-p":
                    problemsOnly = true;
                    break;
                default:
                    RejectUnknownOption(args[i]);
                    targets.Add(args[i]);
                    break;
            }
        }

        if (targets.Count == 0)
        {
            throw new UsageException("Name at least one image file or folder. Example: amigavirusscan-cli scan C:\\Amiga\\Disks -r");
        }

        List<string> files = CollectFiles(targets, recursive, out bool missing);
        BootBlockScanner scanner = new();

        int found = 0;
        int failed = missing ? 1 : 0;
        int[] perVerdict = new int[Enum.GetValues<ScanVerdict>().Length];

        Utf8JsonWriter? writer = null;
        MemoryStream? jsonBuffer = null;
        if (json)
        {
            jsonBuffer = new MemoryStream();
            writer = new Utf8JsonWriter(jsonBuffer, new JsonWriterOptions { Indented = true });
            writer.WriteStartArray();
        }

        for (int i = 0; i < files.Count; i++)
        {
            ScanResult result;
            try
            {
                result = scanner.ScanFile(files[i]);
            }
            catch (Exception error) when (error is AdfFormatException or IOException or UnauthorizedAccessException)
            {
                failed++;
                if (writer is not null)
                {
                    writer.WriteStartObject();
                    writer.WriteString("file", files[i]);
                    writer.WriteString("error", error.Message);
                    writer.WriteEndObject();
                }
                else
                {
                    WriteColoured("ERROR        ", ConsoleColor.Magenta);
                    _out.WriteLine(files[i]);
                    _out.WriteLine("             " + error.Message);
                }

                continue;
            }

            perVerdict[(int)result.Verdict]++;
            if (result.NeedsRepair)
            {
                found++;
            }

            if (writer is not null)
            {
                WriteJson(writer, result);
                continue;
            }

            bool problem = result.NeedsRepair || result.LamerDamagedBlocks.Count > 0;
            if (problemsOnly && !problem)
            {
                continue;
            }

            PrintResultLine(result);
            if (verbose || problem)
            {
                PrintResultDetail(result, verbose);
            }
        }

        if (writer is not null)
        {
            writer.WriteEndArray();
            writer.Flush();
            _out.WriteLine(Encoding.UTF8.GetString(jsonBuffer!.GetBuffer(), 0, (int)jsonBuffer.Length));
            writer.Dispose();
            jsonBuffer.Dispose();
        }
        else
        {
            _out.WriteLine();
            _out.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "{0} image(s): {1} virus, {2} suspicious, {3} unknown boot code, {4} known harmless, {5} clean, {6} not bootable, {7} could not be read.",
                files.Count,
                perVerdict[(int)ScanVerdict.Virus],
                perVerdict[(int)ScanVerdict.Suspicious],
                perVerdict[(int)ScanVerdict.Unknown],
                perVerdict[(int)ScanVerdict.KnownHarmless],
                perVerdict[(int)ScanVerdict.Clean],
                perVerdict[(int)ScanVerdict.NotBootable],
                failed));
        }

        if (failed > 0)
        {
            return ExitError;
        }

        return found > 0 ? ExitFound : ExitClean;
    }

    // ---------------------------------------------------------------------------------------
    // info
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>info</c> command: everything about one image, with a hex dump of its boot block.
    /// </summary>
    private int Info(ReadOnlySpan<string> args)
    {
        if (args.Length != 1)
        {
            throw new UsageException("Name one image file. Example: amigavirusscan-cli info game.adf");
        }

        RejectUnknownOption(args[0]);

        ScanResult result;
        try
        {
            result = new BootBlockScanner().ScanFile(args[0]);
        }
        catch (Exception error) when (error is AdfFormatException or IOException or UnauthorizedAccessException)
        {
            _error.WriteLine(args[0] + ": " + error.Message);
            return ExitError;
        }

        PrintResultLine(result);
        PrintResultDetail(result, verbose: true);

        ScanReport.WriteTextsAndDump(_out, result);
        return result.NeedsRepair ? ExitFound : ExitClean;
    }

    // ---------------------------------------------------------------------------------------
    // repair
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>repair</c> command: replace the boot block of each image that needs it.
    /// </summary>
    private int Repair(ReadOnlySpan<string> args)
    {
        bool recursive = IsSwitchedOn(RecursiveVariable);
        bool backup = !IsSwitchedOn(NoBackupVariable);
        bool force = false;
        bool dryRun = false;
        RepairAction action = RepairAction.InstallStandard;
        StandardBootKind bootCode = StandardBootKind.None;
        byte? flags = null;
        string? fromFile = null;
        List<string> targets = [];

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--recursive":
                case "-r":
                    recursive = true;
                    break;
                case "--no-backup":
                    backup = false;
                    break;
                case "--force":
                    force = true;
                    break;
                case "--dry-run":
                    dryRun = true;
                    break;
                case "--clear":
                    action = RepairAction.MakeNotBootable;
                    break;
                case "--install":
                    action = RepairAction.InstallStandard;
                    bootCode = OptionValue(args, ref i).ToLowerInvariant() switch
                    {
                        "auto" => StandardBootKind.None,
                        "1x" or "1.x" or "1.3" => StandardBootKind.Kickstart1x,
                        "2x" or "2.x" or "2.0" or "3.x" => StandardBootKind.Kickstart2x,
                        _ => throw new UsageException("--install takes auto, 1x or 2x."),
                    };
                    break;
                case "--from":
                    action = RepairAction.WriteFromFile;
                    fromFile = OptionValue(args, ref i);
                    break;
                case "--flags":
                    if (!byte.TryParse(OptionValue(args, ref i), NumberStyles.None, CultureInfo.InvariantCulture, out byte parsed) || parsed > 7)
                    {
                        throw new UsageException("--flags takes a number from 0 to 7 (0 = Old File System, 1 = Fast File System).");
                    }

                    flags = parsed;
                    break;
                default:
                    RejectUnknownOption(args[i]);
                    targets.Add(args[i]);
                    break;
            }
        }

        if (targets.Count == 0)
        {
            throw new UsageException("Name at least one image file or folder. Example: amigavirusscan-cli repair infected.adf");
        }

        RepairOptions options = new()
        {
            Action = action,
            BootCode = bootCode,
            FileSystemFlags = flags,
            BootBlockFile = fromFile,
            Backup = backup,
        };

        List<string> files = CollectFiles(targets, recursive, out bool missing);
        BootBlockScanner scanner = new();
        int repaired = 0;
        int wouldRepair = 0;
        int skipped = 0;
        int failed = missing ? 1 : 0;

        for (int i = 0; i < files.Count; i++)
        {
            try
            {
                AdfImage image = AdfImage.Load(files[i]);
                ScanResult before = scanner.Scan(image);

                // Without --force only a virus or suspicious boot block is replaced. A game's own
                // loader must not be wiped just because the disk was in the folder.
                if (!before.NeedsRepair && !force)
                {
                    skipped++;
                    WriteColoured("LEFT ALONE   ", ConsoleColor.DarkGray);
                    _out.WriteLine(files[i]);
                    _out.WriteLine("             " + VerdictWord(before.Verdict) + ": " + before.Title + ". Add --force to replace it anyway.");
                    continue;
                }

                if (dryRun)
                {
                    BootBlockRepairer.BuildNewBlock(image.BootBlockBytes, options, out string wouldDo);
                    wouldRepair++;
                    WriteColoured("WOULD REPAIR ", ConsoleColor.Yellow);
                    _out.WriteLine(files[i]);
                    _out.WriteLine("             Found: " + before.Title);
                    _out.WriteLine("             " + wouldDo.Replace("Installed", "Would install", StringComparison.Ordinal)
                        .Replace("Removed", "Would remove", StringComparison.Ordinal)
                        .Replace("Wrote", "Would write", StringComparison.Ordinal));
                    continue;
                }

                RepairResult result = BootBlockRepairer.Repair(image, options);
                ScanResult after = scanner.ScanFile(files[i]);
                repaired++;

                WriteColoured("REPAIRED     ", ConsoleColor.Green);
                _out.WriteLine(files[i]);
                _out.WriteLine("             Was: " + before.Title);
                _out.WriteLine("             " + result.Summary);
                _out.WriteLine("             Now: " + VerdictWord(after.Verdict) + ": " + after.Title);
                if (result.BackupPath is not null)
                {
                    _out.WriteLine("             Old boot block saved in " + result.BackupPath);
                }

                if (before.LamerDamagedBlocks.Count > 0)
                {
                    _out.WriteLine("             " + ScanReport.LamerLine(before));
                }
            }
            catch (Exception error) when (error is AdfFormatException or RepairException or IOException or UnauthorizedAccessException)
            {
                failed++;
                WriteColoured("FAILED       ", ConsoleColor.Magenta);
                _out.WriteLine(files[i]);
                _out.WriteLine("             " + error.Message);
            }
        }

        _out.WriteLine();
        _out.WriteLine(string.Format(
            CultureInfo.InvariantCulture,
            dryRun
                ? "{0} image(s): {4} would be repaired, {2} left alone, {3} failed. Nothing was changed."
                : "{0} image(s): {1} repaired, {2} left alone, {3} failed.",
            files.Count,
            repaired,
            skipped,
            failed,
            wouldRepair));
        return failed > 0 ? ExitError : ExitClean;
    }

    // ---------------------------------------------------------------------------------------
    // extract
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>extract</c> command: save the boot block of an image as a 1024-byte file.
    /// </summary>
    private int Extract(ReadOnlySpan<string> args)
    {
        if (args.Length != 2)
        {
            throw new UsageException("Name the image and the file to write. Example: amigavirusscan-cli extract game.adf game.bootblock");
        }

        try
        {
            AdfImage image = AdfImage.Load(args[0]);

            // CreateNew: an existing file is never overwritten by this command.
            using FileStream stream = FileOpener.Open(args[1], FileMode.CreateNew, FileAccess.Write, FileShare.None);
            stream.Write(image.BootBlockBytes);
        }
        catch (Exception error) when (error is AdfFormatException or IOException or UnauthorizedAccessException)
        {
            _error.WriteLine(error.Message);
            return ExitError;
        }

        _out.WriteLine("Wrote the 1024-byte boot block of " + args[0] + " to " + args[1]);
        return ExitClean;
    }

    // ---------------------------------------------------------------------------------------
    // database
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>database</c> command: say what the built-in list holds, or print its names.
    /// </summary>
    private int Database(ReadOnlySpan<string> args)
    {
        bool listViruses = false;
        bool listAll = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--viruses":
                    listViruses = true;
                    break;
                case "--all":
                    listAll = true;
                    break;
                default:
                    throw new UsageException("database takes --viruses or --all, nothing else.");
            }
        }

        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();
        if (listViruses || listAll)
        {
            for (int i = 0; i < database.Entries.Count; i++)
            {
                KnownBootBlock entry = database.Entries[i];
                if (listAll || entry.IsVirus)
                {
                    _out.WriteLine(listAll ? entry.ClassName.PadRight(22) + " " + entry.Name : entry.Name);
                }
            }

            return ExitClean;
        }

        _out.WriteLine("Built-in boot block database");
        _out.WriteLine("  Known boot blocks : " + database.EntryCount.ToString("N0", CultureInfo.InvariantCulture));
        _out.WriteLine("  Classed as virus  : " + database.VirusCount.ToString("N0", CultureInfo.InvariantCulture));
        _out.WriteLine("  Source            : the database of Amiga Bootblock Reader 6.0 by Jason and Jordan Smith");
        _out.WriteLine("                      https://github.com/jasonthesmith79/AmigaBootBlockReader");
        _out.WriteLine("  List the names with \"amigavirusscan-cli database --viruses\" or \"--all\".");
        return ExitClean;
    }

    // ---------------------------------------------------------------------------------------
    // printing
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// Prints the one-line result: the verdict word, the file, what was found.
    /// </summary>
    private void PrintResultLine(ScanResult result)
    {
        WriteColoured(VerdictWord(result.Verdict).PadRight(13), VerdictColour(result.Verdict));
        _out.WriteLine(result.Path);
        _out.WriteLine("             " + result.Title);
    }

    /// <summary>
    /// Prints the lines under a result: why, the checksum, the findings, the damage.
    /// </summary>
    /// <remarks>
    /// The text is made by the shared library, so the window program shows the same lines.
    /// </remarks>
    private void PrintResultDetail(ScanResult result, bool verbose) => ScanReport.WriteDetail(_out, result, verbose);

    /// <summary>
    /// Writes one scan result as a JSON object.
    /// </summary>
    private static void WriteJson(Utf8JsonWriter writer, ScanResult result)
    {
        writer.WriteStartObject();
        writer.WriteString("file", result.Path);
        writer.WriteString("verdict", result.Verdict.ToString());
        writer.WriteString("title", result.Title);
        writer.WriteString("explanation", result.Explanation);
        writer.WriteBoolean("needsRepair", result.NeedsRepair);
        writer.WriteBoolean("bootable", result.Bootable);
        writer.WriteString("diskType", result.DiskType);
        writer.WriteNumber("imageBytes", result.ImageLength);
        writer.WriteBoolean("compressed", result.Container == AdfContainer.Gzip);
        writer.WriteString("checksumStored", result.StoredChecksum.ToString("X8", CultureInfo.InvariantCulture));
        writer.WriteString("checksumRight", result.ComputedChecksum.ToString("X8", CultureInfo.InvariantCulture));
        writer.WriteBoolean("checksumValid", result.ChecksumValid);
        writer.WriteString("crc32", result.DatabaseCrc.ToString("X8", CultureInfo.InvariantCulture));

        if (result.Match is DatabaseMatch match)
        {
            writer.WriteStartObject("database");
            writer.WriteString("name", match.Entry.Name);
            writer.WriteString("class", match.Entry.ClassName);
            writer.WriteBoolean("virus", match.Entry.IsVirus);
            writer.WriteString("matchedBy", match.Method.ToString());
            writer.WriteString("notes", match.Entry.Notes);
            writer.WriteEndObject();
        }

        writer.WriteStartArray("codeFindings");
        for (int i = 0; i < result.Analysis.Findings.Count; i++)
        {
            writer.WriteStartObject();
            writer.WriteString("kind", result.Analysis.Findings[i].Kind.ToString());
            writer.WriteNumber("offset", result.Analysis.Findings[i].Offset);
            writer.WriteEndObject();
        }

        writer.WriteEndArray();

        writer.WriteStartArray("lamerDamagedBlocks");
        for (int i = 0; i < result.LamerDamagedBlocks.Count; i++)
        {
            writer.WriteNumberValue(result.LamerDamagedBlocks[i]);
        }

        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    /// <summary>
    /// The word printed in front of a result line.
    /// </summary>
    private static string VerdictWord(ScanVerdict verdict) => ScanReport.VerdictWord(verdict);

    /// <summary>
    /// The console colour of a verdict word.
    /// </summary>
    private static ConsoleColor VerdictColour(ScanVerdict verdict) => verdict switch
    {
        ScanVerdict.Clean => ConsoleColor.Green,
        ScanVerdict.KnownHarmless => ConsoleColor.Green,
        ScanVerdict.NotBootable => ConsoleColor.DarkGray,
        ScanVerdict.Unknown => ConsoleColor.Cyan,
        ScanVerdict.Suspicious => ConsoleColor.Yellow,
        ScanVerdict.Virus => ConsoleColor.Red,
        _ => ConsoleColor.Gray,
    };

    /// <summary>
    /// Writes text in a colour when colours are on, plain otherwise.
    /// </summary>
    private void WriteColoured(string text, ConsoleColor colour)
    {
        if (!_useColour)
        {
            _out.Write(text);
            return;
        }

        ConsoleColor before = Console.ForegroundColor;
        Console.ForegroundColor = colour;
        _out.Write(text);
        Console.ForegroundColor = before;
    }

    // ---------------------------------------------------------------------------------------
    // arguments and files
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// Turns the named files and folders into a sorted list of image files. A named FILE is taken
    /// whatever its extension; in a FOLDER only files with an image ending are taken.
    /// </summary>
    private List<string> CollectFiles(List<string> targets, bool recursive, out bool missing)
    {
        missing = false;
        List<string> files = [];
        for (int i = 0; i < targets.Count; i++)
        {
            string target = targets[i];
            if (File.Exists(target))
            {
                files.Add(target);
            }
            else if (Directory.Exists(target))
            {
                ImageFiles.AddFromFolder(target, recursive, files);
            }
            else
            {
                missing = true;
                _error.WriteLine("Not found: " + target);
            }
        }

        return files;
    }

    /// <summary>
    /// Returns the value that follows an option, and moves the index onto it.
    /// </summary>
    private static string OptionValue(ReadOnlySpan<string> args, ref int index)
    {
        if (index + 1 >= args.Length)
        {
            throw new UsageException(args[index] + " needs a value after it.");
        }

        index++;
        return args[index];
    }

    /// <summary>
    /// Stops with a message when an argument looks like an option this command does not have.
    /// </summary>
    private static void RejectUnknownOption(string argument)
    {
        if (argument.StartsWith("--", StringComparison.Ordinal))
        {
            throw new UsageException("Unknown option " + argument + ". Run \"amigavirusscan-cli help\" for the list.");
        }
    }

    /// <summary>
    /// Tells whether an environment variable is set to 1, true or yes.
    /// </summary>
    private static bool IsSwitchedOn(string variable)
    {
        string? value = Environment.GetEnvironmentVariable(variable);
        return value is not null
            && (value == "1"
                || value.Equals("true", StringComparison.OrdinalIgnoreCase)
                || value.Equals("yes", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Prints the program name, version and build date.
    /// </summary>
    private void PrintVersion()
    {
        Assembly assembly = typeof(CliApp).Assembly;
        string version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? assembly.GetName().Version?.ToString()
            ?? "unknown";

        // The SDK adds "+<commit>" to the version when it knows one; the plain number is enough here.
        int plus = version.IndexOf('+', StringComparison.Ordinal);
        if (plus >= 0)
        {
            version = version.Substring(0, plus);
        }

        string built = string.Empty;
        object[] metadata = assembly.GetCustomAttributes(typeof(AssemblyMetadataAttribute), inherit: false);
        string? date = null;
        string? time = null;
        for (int i = 0; i < metadata.Length; i++)
        {
            AssemblyMetadataAttribute item = (AssemblyMetadataAttribute)metadata[i];
            if (item.Key == "BuildDate")
            {
                date = item.Value;
            }
            else if (item.Key == "BuildTime")
            {
                time = item.Value;
            }
        }

        if (date is not null)
        {
            built = ", built " + date + (time is null ? string.Empty : " " + time);
        }

        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();
        _out.WriteLine("amigavirusscan-cli " + version + built);
        _out.WriteLine("Knows " + database.EntryCount.ToString("N0", CultureInfo.InvariantCulture) + " boot blocks, "
            + database.VirusCount.ToString("N0", CultureInfo.InvariantCulture) + " of them viruses.");
    }

    /// <summary>
    /// Prints the help text.
    /// </summary>
    private void PrintHelp()
    {
        _out.Write(
            """
            amigavirusscan-cli - finds and removes boot block viruses in Amiga floppy images (ADF)

            USAGE
              amigavirusscan-cli scan <file or folder>... [options]
              amigavirusscan-cli info <file>
              amigavirusscan-cli repair <file or folder>... [options]
              amigavirusscan-cli extract <file> <output file>
              amigavirusscan-cli database [--viruses | --all]
              amigavirusscan-cli version
              amigavirusscan-cli help

            SCAN - judge the boot block of each image, one result per image
              -r, --recursive       also look in sub-folders          (or set AMIGAVIRUSSCAN_RECURSIVE=1)
              -v, --verbose         show checksum, disk type and code findings for every image
              -p, --problems-only   print only images with a virus, suspicious code or damage
                  --json            print the results as JSON instead of text

              A named file is scanned whatever its extension. In a folder, files ending in
              .adf, .adz, .afd and .adf.gz are scanned.

              Verdicts:
                CLEAN         Commodore's standard boot block, byte for byte
                NOT BOOTABLE  no boot code, or the Kickstart ROM would refuse to run it
                KNOWN         a boot block known by name that is not a virus (loader, intro, utility)
                UNKNOWN       boot code that is not known and does not behave like a virus
                SUSPICIOUS    boot code that is not known, survives a reset AND can change disks
                VIRUS         a boot block known by name as a virus

            INFO - everything about one image, with a hex dump of its boot block

            REPAIR - replace the boot block of images with a VIRUS or SUSPICIOUS verdict
                  --install <auto|1x|2x>   write Commodore's standard boot block (the default).
                                           auto = 1.x code for an Old File System disk, 2.x code otherwise
                  --clear                  write a boot block with no code: the disk no longer boots
                  --from <file>            write the boot block from a 1024-byte file
                  --flags <0..7>           file system flags to write (default: keep the disk's own)
                  --no-backup              do not save the old boot block (or set AMIGAVIRUSSCAN_NO_BACKUP=1)
                  --force                  also replace boot blocks that are not a virus
                  --dry-run                say what would be done, change nothing
              -r, --recursive              also look in sub-folders

              Only the first 1024 bytes of the image change. The old boot block is saved beside the
              image as <name>.bootblock.bak. Only plain .adf files are changed, not compressed ones.

              A disk that had its own boot code (many games) lost that code when the virus wrote
              itself over it. Repair removes the virus; it cannot bring the game's loader back.

            EXTRACT - save the 1024-byte boot block of an image to a file

            DATABASE - what the built-in list of known boot blocks holds

            EXIT CODE
              0  no virus and no suspicious boot code found
              1  a virus or suspicious boot code was found
              2  wrong command line, or a file could not be read or written

            """);
    }

    /// <summary>
    /// A wrong command line. The message is what the user is told.
    /// </summary>
    private sealed class UsageException : Exception
    {
        public UsageException(string message)
            : base(message)
        {
        }
    }
}
