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
using System.Net.Http;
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
    /// Exit code: at least one virus (in a boot block or a file) or suspicious boot block was found.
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

    /// <summary>
    /// Environment variable: set to 1 to check boot blocks and no files, like <c>--boot-only</c>.
    /// </summary>
    public const string BootOnlyVariable = "AMIGAVIRUSSCAN_BOOT_ONLY";

    /// <summary>
    /// Environment variable: the folder the Amiga virus library is kept in, instead of the one in the data folder.
    /// </summary>
    public const string LibraryVariable = "AMIGAVIRUSSCAN_VIRUS_LIBRARY";

    /// <summary>
    /// The environment variable that names another folder for the log of changes.
    /// </summary>
    public const string LogVariable = "AMIGAVIRUSSCAN_LOG_FOLDER";

    private readonly TextWriter _out;
    private readonly TextWriter _error;
    private readonly bool _useColour;
    private readonly string? _libraryFolder;
    private readonly HttpClient? _client;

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
    /// <param name="libraryFolder">
    /// Where the Amiga virus library is kept; <see langword="null"/> when there is no such place.
    /// </param>
    /// <param name="client">
    /// What downloads the library; <see langword="null"/> for a normal one.
    /// </param>
    public CliApp(TextWriter output, TextWriter error, bool useColour, string? libraryFolder = null, HttpClient? client = null)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        _out = output;
        _error = error;
        _useColour = useColour;
        _libraryFolder = libraryFolder;
        _client = client;
    }

    /// <summary>
    /// The log that tells what a repair changed; <see langword="null"/> writes none.
    /// </summary>
    public ChangeLog? Log { get; init; }

    /// <summary>
    /// A virus library to use instead of the downloaded one. For the tests.
    /// </summary>
    internal IVirusLibrary? LibraryForTests { get; set; }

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
                case "library":
                    return Library(rest);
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
        bool checkFiles = !IsSwitchedOn(BootOnlyVariable);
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
                case "--boot-only":
                    checkFiles = false;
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
        DiskScanner scanner = new(OpenLibrary(checkFiles, out bool libraryBroken), checkFiles);

        int found = 0;
        int failed = missing || libraryBroken ? 1 : 0;
        int hardDisks = 0;
        int archives = 0;
        int infectedFiles = 0;
        int virusDisks = 0;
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
            DiskScanResult result;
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

            // An image counts once: under its virus, or else under its boot block's verdict.
            infectedFiles += result.InfectedFiles;
            if (result.Verdict == DiskVerdict.Virus)
            {
                virusDisks++;
            }
            else if (result.Verdict == DiskVerdict.Suspicious)
            {
                perVerdict[(int)ScanVerdict.Suspicious]++;
            }
            else if (result.Boot is not null)
            {
                perVerdict[(int)result.Boot.Verdict]++;
            }
            else if (result.IsArchive)
            {
                archives++;
            }
            else
            {
                hardDisks++;
            }

            if (result.Verdict is DiskVerdict.Virus or DiskVerdict.Suspicious)
            {
                found++;
            }

            if (writer is not null)
            {
                WriteJson(writer, result);
                continue;
            }

            bool problem = result.Verdict is DiskVerdict.Virus or DiskVerdict.Suspicious
                || result.Boot?.LamerDamagedBlocks.Count > 0
                || result.Files?.NotChecked.Count > 0
                || result.Files?.Damaged.Count > 0
                || result.Files?.Scrambled > 0;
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
                "{0} image(s): {1} virus, {2} suspicious, {3} unknown boot code, {4} known harmless, {5} clean, {6} not bootable, {7} could not be read.{8}{9}{10}",
                files.Count,
                virusDisks,
                perVerdict[(int)ScanVerdict.Suspicious],
                perVerdict[(int)ScanVerdict.Unknown],
                perVerdict[(int)ScanVerdict.KnownHarmless],
                perVerdict[(int)ScanVerdict.Clean],
                perVerdict[(int)ScanVerdict.NotBootable],
                failed,
                hardDisks == 0 ? string.Empty : " " + hardDisks.ToString(CultureInfo.InvariantCulture) + " hard disk(s) without a known virus or not checked.",
                archives == 0 ? string.Empty : " " + archives.ToString(CultureInfo.InvariantCulture) + " archive(s) without a known virus or not checked.",
                infectedFiles == 0 ? string.Empty : " " + infectedFiles.ToString(CultureInfo.InvariantCulture) + " infected file(s) on the disks."));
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

        bool checkFiles = !IsSwitchedOn(BootOnlyVariable);
        DiskScanResult result;
        IVirusLibrary? library = OpenLibrary(checkFiles, out bool libraryBroken);
        try
        {
            result = new DiskScanner(library, checkFiles).ScanFile(args[0]);
        }
        catch (Exception error) when (error is AdfFormatException or IOException or UnauthorizedAccessException)
        {
            _error.WriteLine(args[0] + ": " + error.Message);
            return ExitError;
        }

        PrintResultLine(result);
        PrintResultDetail(result, verbose: true);

        if (result.Boot is not null)
        {
            ScanReport.WriteTextsAndDump(_out, result.Boot);
        }

        if (libraryBroken)
        {
            return ExitError;
        }

        return result.Verdict is DiskVerdict.Virus or DiskVerdict.Suspicious ? ExitFound : ExitClean;
    }

    // ---------------------------------------------------------------------------------------
    // repair
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>repair</c> command: take viruses out of the files and replace the boot block of each image that needs it.
    /// </summary>
    private int Repair(ReadOnlySpan<string> args)
    {
        bool recursive = IsSwitchedOn(RecursiveVariable);
        bool backup = !IsSwitchedOn(NoBackupVariable);
        bool checkFiles = !IsSwitchedOn(BootOnlyVariable);
        bool deleteViruses = false;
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
                case "--boot-only":
                    checkFiles = false;
                    break;
                case "--delete-viruses":
                    deleteViruses = true;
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
        IVirusLibrary? library = OpenLibrary(checkFiles, out bool libraryBroken);
        DiskScanner scanner = new(library, checkFiles);
        int repaired = 0;
        int wouldRepair = 0;
        int skipped = 0;
        int failed = missing ? 1 : 0;
        int stillInfected = 0;
        bool logged = false;
        string logProblem = string.Empty;

        for (int i = 0; i < files.Count; i++)
        {
            try
            {
                DiskScanResult before = scanner.ScanFile(files[i]);
                FileRepairPlan? plan = before.NeedsFileRepair ? FileRepairer.Plan(files[i], library!) : null;
                bool repairFiles = plan is not null && plan.HasWork(deleteViruses);

                // Without --force only a virus or suspicious boot block is replaced. A game's own
                // loader must not be wiped just because the disk was in the folder.
                bool repairBoot = before.NeedsBootRepair || (force && before.Boot is not null);
                if (plan is not null && (plan.Items.Count > plan.TakeOuts + (deleteViruses ? plan.Deletes : 0)))
                {
                    stillInfected++;
                }

                if (!repairFiles && !repairBoot)
                {
                    skipped++;
                    WriteColoured("LEFT ALONE   ", ConsoleColor.DarkGray);
                    _out.WriteLine(files[i]);
                    _out.WriteLine("             " + DiskReport.VerdictWord(before) + ": " + DiskReport.Title(before) + "."
                        + (before.IsArchive ? " Archives are only read, never changed." : before.Boot is null || plan is not null ? string.Empty : " Add --force to replace the boot block anyway."));
                    PrintPlan(plan, deleteViruses, done: false);
                    continue;
                }

                if (dryRun)
                {
                    wouldRepair++;
                    WriteColoured("WOULD REPAIR ", ConsoleColor.Yellow);
                    _out.WriteLine(files[i]);
                    _out.WriteLine("             Found: " + DiskReport.Title(before));
                    PrintPlan(plan, deleteViruses, done: false);
                    if (repairBoot)
                    {
                        BootBlockRepairer.BuildNewBlock(AdfImage.Load(files[i]).BootBlockBytes, options, out string wouldDo);
                        _out.WriteLine("             " + wouldDo.Replace("Installed", "Would install", StringComparison.Ordinal)
                            .Replace("Removed", "Would remove", StringComparison.Ordinal)
                            .Replace("Wrote", "Would write", StringComparison.Ordinal));
                    }

                    continue;
                }

                // The files first: the copy that is kept then has the old boot block in it too.
                FileRepairResult? filesDone = repairFiles ? FileRepairer.Repair(plan!, deleteViruses) : null;
                RepairResult? bootDone = null;
                string bootProblem = string.Empty;
                try
                {
                    bootDone = repairBoot ? BootBlockRepairer.Repair(AdfImage.Load(files[i]), options) : null;
                }
                catch (Exception error) when (filesDone is not null && error is RepairException or IOException or UnauthorizedAccessException)
                {
                    // What was done with the files is still told.
                    bootProblem = "The boot block was not repaired: " + error.Message;
                }

                // Written before anything else can go wrong.
                List<string> changes = [];
                if (filesDone is not null)
                {
                    changes.AddRange(ChangeLog.Lines(plan!, filesDone));
                }

                if (bootDone is not null)
                {
                    changes.AddRange(ChangeLog.Lines(before.Boot!.Title, bootDone));
                }

                if (Log is not null && changes.Count > 0)
                {
                    try
                    {
                        Log.Add(files[i], changes);
                        logged = true;
                    }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                    {
                        logProblem = error.Message;
                    }
                }

                DiskScanResult after = scanner.ScanFile(files[i]);
                if (bootProblem.Length == 0)
                {
                    repaired++;
                    WriteColoured("REPAIRED     ", ConsoleColor.Green);
                }
                else
                {
                    failed++;
                    WriteColoured("FAILED       ", ConsoleColor.Magenta);
                }

                _out.WriteLine(files[i]);
                _out.WriteLine("             Was: " + DiskReport.Title(before));
                PrintPlan(plan, deleteViruses, done: true);
                if (bootDone is not null || bootProblem.Length > 0)
                {
                    _out.WriteLine("             " + (bootDone?.Summary ?? bootProblem));
                }

                _out.WriteLine("             Now: " + DiskReport.VerdictWord(after) + ": " + DiskReport.Title(after));
                if (filesDone?.BackupPath is not null)
                {
                    _out.WriteLine("             The image as it was is saved in " + filesDone.BackupPath);
                }

                if (bootDone?.BackupPath is not null)
                {
                    _out.WriteLine("             Old boot block saved in " + bootDone.BackupPath);
                }

                if (before.Boot?.LamerDamagedBlocks.Count > 0)
                {
                    _out.WriteLine("             " + ScanReport.LamerLine(before.Boot));
                }
            }
            catch (Exception error) when (error is AdfFormatException or RepairException or VirusLibraryException or IOException or InvalidDataException or UnauthorizedAccessException)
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
        if (stillInfected > 0)
        {
            _out.WriteLine(stillInfected.ToString(CultureInfo.InvariantCulture) + " image(s) " + (dryRun ? "would still have" : "still have") + " infected files."
                + (deleteViruses ? string.Empty : " Add --delete-viruses to delete files that are a virus as a whole."));
        }

        if (logged)
        {
            _out.WriteLine("What was changed is written in the log: " + Log!.FilePath);
        }

        if (logProblem.Length > 0)
        {
            _error.WriteLine("The log of changes could not be written: " + logProblem);
        }

        return failed > 0 || libraryBroken || logProblem.Length > 0 ? ExitError : stillInfected > 0 && !dryRun ? ExitFound : ExitClean;
    }

    // One line for each infected file and what is done with it.
    private void PrintPlan(FileRepairPlan? plan, bool deleteViruses, bool done)
    {
        if (plan is null)
        {
            return;
        }

        for (int i = 0; i < plan.Items.Count; i++)
        {
            _out.WriteLine("             " + plan.Items[i].Describe(deleteViruses, done));
        }

        if (plan.ScrambledBlocks > 0)
        {
            _out.WriteLine("             " + plan.ScrambledBlocks.ToString("N0", CultureInfo.InvariantCulture)
                + " block(s) scrambled by the Saddam virus " + (done ? "put right." : "will be put right."));
        }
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
    // library
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// The <c>library</c> command: say whether the Amiga virus library is there, download it, or list
    /// what it knows.
    /// </summary>
    private int Library(ReadOnlySpan<string> args)
    {
        if (args.Length > 1 || (args.Length == 1 && args[0] is not ("download" or "--viruses")))
        {
            throw new UsageException("library takes download, --viruses, or nothing.");
        }

        if (_libraryFolder is null)
        {
            _error.WriteLine("The program's data folder is not there now (it was moved to a drive that is missing).");
            return ExitError;
        }

        try
        {
            if (args.Length == 1 && args[0] == "download")
            {
                _out.WriteLine("Downloading " + XvsPackage.Address);
                string path = XvsPackage.DownloadAsync(_libraryFolder, _client).GetAwaiter().GetResult();
                _out.WriteLine("Saved, complete and unchanged, as " + path);
            }
            else if (!XvsPackage.IsIn(_libraryFolder))
            {
                _out.WriteLine("The Amiga virus library is not downloaded. Without it only boot blocks are checked, not files.");
                _out.WriteLine("Get it with \"amigavirusscan-cli library download\" (" + (XvsPackage.Size / 1000).ToString(CultureInfo.InvariantCulture) + " KB from aminet.net).");
                return ExitClean;
            }

            XvsLibrary library = XvsPackage.Open(_libraryFolder);
            string[] boot = library.VirusNames(VirusListKind.Boot);
            string[] file = library.VirusNames(VirusListKind.File);
            string[] link = library.VirusNames(VirusListKind.Link);
            string[] data = library.VirusNames(VirusListKind.Data);
            if (args.Length == 1 && args[0] == "--viruses")
            {
                PrintNames("Attaches itself to programs", link);
                PrintNames("Whole program is the virus or trojan", file);
                PrintNames("In files that are not programs", data);
                PrintNames("Boot block", boot);
                return ExitClean;
            }

            _out.WriteLine("Amiga virus library");
            _out.WriteLine("  Version           : " + library.Version);
            _out.WriteLine("  Viruses in files  : " + (file.Length + link.Length + data.Length).ToString(CultureInfo.InvariantCulture)
                + " (" + link.Length.ToString(CultureInfo.InvariantCulture) + " that attach themselves to programs)");
            _out.WriteLine("  Boot block viruses: " + boot.Length.ToString(CultureInfo.InvariantCulture));
            _out.WriteLine("  By                : Georg Wittmann, Alex van Niel and Jan Erik Olausen");
            _out.WriteLine("                      " + XvsPackage.Page);
            return ExitClean;
        }
        catch (Exception error) when (error is VirusLibraryException or IOException or UnauthorizedAccessException)
        {
            _error.WriteLine(error.Message);
            return ExitError;
        }
    }

    private void PrintNames(string heading, string[] names)
    {
        for (int i = 0; i < names.Length; i++)
        {
            _out.WriteLine(heading.PadRight(38) + names[i]);
        }
    }

    // Starts the virus library for a scan. When it was never downloaded that is said once and the boot
    // blocks are still checked. One that is there but does not start is an error.
    private IVirusLibrary? OpenLibrary(bool wanted, out bool broken)
    {
        broken = false;
        if (!wanted || LibraryForTests is not null)
        {
            return LibraryForTests;
        }

        if (_libraryFolder is null || !XvsPackage.IsIn(_libraryFolder))
        {
            _error.WriteLine("Only boot blocks are checked. Checking files needs the Amiga virus library: amigavirusscan-cli library download");
            return null;
        }

        try
        {
            return XvsPackage.Open(_libraryFolder);
        }
        catch (Exception error) when (error is VirusLibraryException or IOException or UnauthorizedAccessException)
        {
            broken = true;
            _error.WriteLine("Only boot blocks are checked. " + error.Message);
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------
    // printing
    // ---------------------------------------------------------------------------------------

    /// <summary>
    /// Prints the one-line result: the verdict word, the file, what was found.
    /// </summary>
    private void PrintResultLine(DiskScanResult result)
    {
        ConsoleColor colour = result.Verdict == DiskVerdict.Virus ? ConsoleColor.Red
            : result.Verdict == DiskVerdict.Suspicious ? VerdictColour(ScanVerdict.Suspicious)
            : result.Boot is not null ? VerdictColour(result.Boot.Verdict)
            : result.Verdict == DiskVerdict.NoVirus ? ConsoleColor.Green : ConsoleColor.Gray;
        WriteColoured(DiskReport.VerdictWord(result).PadRight(13), colour);
        _out.WriteLine(result.Path);
        _out.WriteLine("             " + DiskReport.Title(result));
    }

    /// <summary>
    /// Prints the lines under a result: why, the checksum, the findings, the damage.
    /// </summary>
    /// <remarks>
    /// The text is made by the shared library, so the window program shows the same lines.
    /// </remarks>
    private void PrintResultDetail(DiskScanResult result, bool verbose)
    {
        DiskReport.WriteFiles(_out, result);
        if (result.Boot is not null)
        {
            ScanReport.WriteDetail(_out, result.Boot, verbose);
        }
    }

    /// <summary>
    /// Writes one scan result as a JSON object.
    /// </summary>
    /// <remarks>
    /// <c>verdict</c> is about the whole disk. The boot block has its own, <c>bootVerdict</c>, and a hard disk
    /// or an archive has none of the boot block's fields.
    /// </remarks>
    private static void WriteJson(Utf8JsonWriter writer, DiskScanResult disk)
    {
        writer.WriteStartObject();
        writer.WriteString("file", disk.Path);
        writer.WriteString("verdict", disk.Verdict is DiskVerdict.Virus or DiskVerdict.Suspicious || disk.Boot is null ? disk.Verdict.ToString() : disk.Boot.Verdict.ToString());
        writer.WriteBoolean("hardDisk", disk.IsHardDisk);
        writer.WriteBoolean("archive", disk.IsArchive);
        writer.WriteBoolean("needsRepair", disk.NeedsBootRepair || disk.NeedsFileRepair);
        WriteJsonFiles(writer, disk);
        if (disk.Boot is not null)
        {
            WriteJsonBoot(writer, disk.Boot);
        }

        writer.WriteEndObject();
    }

    private static void WriteJsonFiles(Utf8JsonWriter writer, DiskScanResult disk)
    {
        if (disk.SecondOpinion is not null)
        {
            writer.WriteString("virusLibraryCallsBootBlock", disk.SecondOpinion);
        }

        if (disk.Files is null)
        {
            writer.WriteString("filesNote", disk.FilesNote);
            return;
        }

        writer.WriteNumber("filesChecked", disk.Files.FilesChecked);
        writer.WriteNumber("filesPacked", disk.Files.Packed);
        writer.WriteNumber("filesOpened", disk.Files.Opened);
        writer.WriteNumber("filesUnpacked", disk.Files.Unpacked);
        writer.WriteStartArray("infectedFiles");
        for (int i = 0; i < disk.Files.Infected.Count; i++)
        {
            InfectedFile file = disk.Files.Infected[i];
            writer.WriteStartObject();
            writer.WriteString("path", file.Path);
            writer.WriteNumber("bytes", file.Size);
            writer.WriteString("virus", file.Check.Name);
            writer.WriteString("kind", file.Check.Kind.ToString());
            writer.WriteString("readAbout", VirusPages.OfFile(file.Check.Name).Address);
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
        writer.WriteStartArray("scrambledBySaddam");
        for (int i = 0; i < disk.Files.All.Count; i++)
        {
            if (disk.Files.All[i].IsScrambled)
            {
                writer.WriteStringValue(disk.Files.All[i].Path);
            }
        }

        writer.WriteEndArray();
        writer.WriteStartArray("damaged");
        for (int i = 0; i < disk.Files.Damaged.Count; i++)
        {
            writer.WriteStringValue(disk.Files.Damaged[i]);
        }

        writer.WriteEndArray();
        writer.WriteStartArray("notChecked");
        for (int i = 0; i < disk.Files.NotChecked.Count; i++)
        {
            writer.WriteStringValue(disk.Files.NotChecked[i]);
        }

        writer.WriteEndArray();
    }

    private static void WriteJsonBoot(Utf8JsonWriter writer, ScanResult result)
    {
        writer.WriteString("bootVerdict", result.Verdict.ToString());
        writer.WriteString("title", result.Title);
        writer.WriteString("explanation", result.Explanation);
        writer.WriteBoolean("bootable", result.Bootable);
        writer.WriteString("diskType", result.DiskType);
        writer.WriteNumber("imageBytes", result.ImageLength);
        writer.WriteBoolean("compressed", result.Container is AdfContainer.Gzip or AdfContainer.Dms);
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
            if (match.Entry.IsVirus)
            {
                writer.WriteString("readAbout", VirusPages.OfBootBlock(match.Entry.Name).Address);
            }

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
                List<string> notRead = [];
                ImageFiles.AddFromFolder(target, recursive, files, notRead);
                for (int n = 0; n < notRead.Count; n++)
                {
                    missing = true;
                    _error.WriteLine("Not read: " + notRead[n]);
                }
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
            amigavirusscan-cli - finds viruses in Amiga floppy (ADF) and hard disk (HDF) images
            and in LhA and LZX archives, and removes them from the images

            USAGE
              amigavirusscan-cli scan <file or folder>... [options]
              amigavirusscan-cli info <file>
              amigavirusscan-cli repair <file or folder>... [options]
              amigavirusscan-cli extract <file> <output file>
              amigavirusscan-cli library [download | --viruses]
              amigavirusscan-cli database [--viruses | --all]
              amigavirusscan-cli version
              amigavirusscan-cli help

            SCAN - judge the boot block and the files of each image, one result per image
              -r, --recursive       also look in sub-folders          (or set AMIGAVIRUSSCAN_RECURSIVE=1)
              -v, --verbose         show checksum, disk type and code findings for every image
              -p, --problems-only   print only images with a virus, suspicious code or damage
                  --boot-only       check boot blocks, not files         (or set AMIGAVIRUSSCAN_BOOT_ONLY=1)
                  --json            print the results as JSON instead of text

              A named file is scanned whatever its extension. In a folder, files ending in
              .adf, .adz, .afd, .adf.gz, .hdf, .dms, .lha, .lzh and .lzx are scanned.

              Files are checked with the Amiga virus library, which is downloaded once with
              "library download". Without it only boot blocks are checked.

              Every file in an LhA (.lha, .lzh) or LZX (.lzx) archive is checked. Archives and floppy
              images among the files of a disk or an archive are opened too, also packed floppies
              (.dms). Files packed by PowerPacker or by Rob Northen's program (RNC) are unpacked in
              memory. Files packed in another way are not. An archive and a .dms are only read:
              repair leaves them alone.

              Verdicts:
                CLEAN         Commodore's standard boot block, byte for byte
                NOT BOOTABLE  no boot code, or the Kickstart ROM would refuse to run it
                KNOWN         a boot block known by name that is not a virus (loader, intro, utility)
                UNKNOWN       boot code that is not known and does not behave like a virus
                SUSPICIOUS    boot code that is not known, survives a reset AND can change disks
                VIRUS         a virus known by name, in the boot block or in a file
                NO VIRUS      a hard disk or an archive without a known virus in its files
                NOT CHECKED   a hard disk or an archive whose files could not be checked

            INFO - everything about one image, with a hex dump of its boot block

            REPAIR - take viruses out of files, and replace the boot block of images with a VIRUS or
                     SUSPICIOUS boot block
                  --delete-viruses         delete files that are nothing but a virus; without this
                                           they are named and stay
                  --boot-only              only the boot block, not files (or set AMIGAVIRUSSCAN_BOOT_ONLY=1)
                  --install <auto|1x|2x>   write Commodore's standard boot block (the default).
                                           auto = 1.x code for an Old File System disk, 2.x code otherwise
                  --clear                  write a boot block with no code: the disk no longer boots
                  --from <file>            write the boot block from a 1024-byte file
                  --flags <0..7>           file system flags to write (default: keep the disk's own)
                  --no-backup              do not save the old boot block (or set AMIGAVIRUSSCAN_NO_BACKUP=1)
                  --force                  also replace boot blocks that are not a virus
                  --dry-run                say what would be done, change nothing
              -r, --recursive              also look in sub-folders

              When files are repaired, the whole image as it was is always kept beside the new one as
              <name>.before-repair.bak. A boot block repair changes only the first 1024 bytes, and saves
              the old ones as <name>.bootblock.bak. Compressed and extended .adf files are not changed.

              What was changed is written in a log, the same one as the window program's. The last line
              says where it is; AMIGAVIRUSSCAN_LOG_FOLDER names another folder for it.

              Repairing files needs the Amiga virus library, as scanning them does.

              A disk that had its own boot code (many games) lost that code when the virus wrote
              itself over it. Repair removes the virus; it cannot bring the game's loader back.

            EXTRACT - save the 1024-byte boot block of an image to a file

            LIBRARY - the Amiga virus library (xvs.library) that checks files
                                         say whether it is there and what it knows
              download                   get it from aminet.net (103 KB) and keep it in the data folder,
                                         or in the folder AMIGAVIRUSSCAN_VIRUS_LIBRARY names
              --viruses                  list the names it knows

            DATABASE - what the built-in list of known boot blocks holds

            EXIT CODE
              0  no virus and no suspicious boot code found (files that were not checked are listed)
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
