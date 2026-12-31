//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using AmigaVirusScan.Core;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Runs the real Amiga virus library over a folder of real infected files.
/// </summary>
/// <remarks>
/// The files are live Amiga viruses and are not part of the repository. The test runs when
/// <c>AMIGAVIRUSSCAN_FILE_SAMPLES</c> names their folder and <c>AMIGAVIRUSSCAN_VIRUS_LIBRARY</c> the
/// library's. It writes one line for each file, <c>kind, size, path, name</c>, to
/// <c>file-samples.txt</c> in the test's work folder: the numbers in the documentation come from that.
/// Files inside .lha archives are looked at too.
/// </remarks>
[TestFixture]
public sealed class FileSamplesTests
{
    private readonly StringBuilder _lines = new();
    private readonly List<byte[]> _linkViruses = [];
    private int _files;
    private int _stopped;

    [Test]
    public void The_library_answers_for_every_sample()
    {
        string? folder = Environment.GetEnvironmentVariable("AMIGAVIRUSSCAN_FILE_SAMPLES");
        if (string.IsNullOrEmpty(folder))
        {
            Assert.Ignore("AMIGAVIRUSSCAN_FILE_SAMPLES is not set");
            return;
        }

        XvsLibrary library = XvsLibraryTests.Open();
        string[] files = Directory.GetFiles(folder, "*", SearchOption.AllDirectories);
        Array.Sort(files, StringComparer.Ordinal);
        for (int i = 0; i < files.Length; i++)
        {
            byte[] content = FileOpener.ReadAllBytes(files[i]);
            string name = Path.GetRelativePath(folder, files[i]);
            Check(library, name, content);
            if (content.Length > 21 && content.AsSpan(2, 3).SequenceEqual("-lh"u8))
            {
                CheckArchive(library, name, content);
            }
        }

        string report = Path.Combine(TestContext.CurrentContext.WorkDirectory, "file-samples.txt");
        File.WriteAllText(report, _lines.ToString());
        TestContext.Out.WriteLine(_files + " files, report in " + report);
        Assert.That(_files, Is.GreaterThan(0));
        Assert.That(_stopped, Is.Zero, "the library stopped on a file; the report says which");
        RepairOnFloppies(library);
    }

    // The same files again, now on floppies: every one that can be repaired is clean afterwards, the others are still there.
    private void RepairOnFloppies(XvsLibrary library)
    {
        const int Room = 700_000;
        string path = Path.Combine(TestContext.CurrentContext.WorkDirectory, "samples.adf");
        int takenOut = 0;
        int deleted = 0;
        int left = 0;
        int next = 0;
        while (next < _linkViruses.Count)
        {
            int first = next;
            File.WriteAllBytes(path, DiskScannerTests.Floppy(disk =>
            {
                for (int used = 0; next < _linkViruses.Count && (next == first || used + _linkViruses[next].Length < Room); next++)
                {
                    disk.WriteFile("/f" + next, _linkViruses[next]);
                    used += _linkViruses[next].Length;
                }
            }));

            FileRepairResult result = FileRepairer.Repair(FileRepairer.Plan(path, library), deleteViruses: true);
            takenOut += result.TakenOut.Count;
            deleted += result.Deleted.Count;
            left += result.Left.Count;
            Assert.That(result.TakenOut.Count + result.Deleted.Count + result.Left.Count, Is.EqualTo(next - first));
            Assert.That(new DiskScanner(library).ScanFile(path).InfectedFiles, Is.EqualTo(result.Left.Count));
            File.Delete(path);
            File.Delete(path + FileRepairer.BackupSuffix);
        }

        TestContext.Out.WriteLine("On floppies: " + takenOut + " taken out, " + deleted + " deleted, " + left + " left");
    }

    private void Check(XvsLibrary library, string name, byte[] content)
    {
        _files++;
        string answer;
        try
        {
            FileCheck check = library.CheckFile(content);
            answer = check.Kind + "\t" + content.Length + "\t" + name + "\t" + check.Name;
            if (check.Kind == AmigaFileKind.LinkVirus)
            {
                answer += "\t" + Repair(library, content);
                _linkViruses.Add(content);
            }
        }
        catch (VirusLibraryException error)
        {
            _stopped++;
            answer = "STOPPED\t" + content.Length + "\t" + name + "\t" + error.Message;
        }

        _lines.Append(DiskReport.Visible(answer.Replace('\t', '|'))).Append('\n');
    }

    // Takes out one virus after another, as there can be several, and says what is left.
    private static string Repair(XvsLibrary library, byte[] content)
    {
        string before = AmigaProgram.WhyNotWhole(content);
        for (int times = 1; times <= 20; times++)
        {
            FileRepair repair = library.RepairFile(content);
            if (repair.Content is null)
            {
                return "NOT REPAIRED\t" + times + "\t" + repair.Problem + "\t" + before;
            }

            content = repair.Content;
            FileCheck left = library.CheckFile(content);
            if (left.Kind != AmigaFileKind.LinkVirus)
            {
                return (left.IsVirus ? "STILL A VIRUS" : "REPAIRED") + "\t" + times + "\t" + left.Kind + " " + left.Name + "\t"
                    + before + "\t" + AmigaProgram.WhyNotWhole(content) + "\t" + content.Length;
            }
        }

        return "NO END";
    }

    private void CheckArchive(XvsLibrary library, string name, byte[] content)
    {
        using LhaDriver archive = new();
        try
        {
            archive.Mount(new MemoryStream(content, writable: false), readOnly: true);
            CheckFolder(library, archive, name, "/");
        }
        catch (Exception error) when (error is IOException or InvalidDataException)
        {
            _lines.Append("ARCHIVE|").Append(content.Length).Append('|').Append(name).Append('|').Append(error.Message).Append('\n');
        }
    }

    private void CheckFolder(XvsLibrary library, IFileSystemDriver archive, string name, string folder)
    {
        DirectoryEntry[] entries = archive.ListDirectory(folder);
        for (int i = 0; i < entries.Length; i++)
        {
            string path = folder == "/" ? "/" + entries[i].Name : folder + "/" + entries[i].Name;
            if (entries[i].Metadata.IsDirectory)
            {
                CheckFolder(library, archive, name, path);
                continue;
            }

            byte[] content;
            try
            {
                content = archive.ReadFile(path);
            }
            catch (Exception error) when (error is IOException or InvalidDataException)
            {
                _lines.Append("ARCHIVE|0|").Append(name).Append(path).Append('|').Append(error.Message).Append('\n');
                continue;
            }

            Check(library, name + path, content);
        }
    }
}
