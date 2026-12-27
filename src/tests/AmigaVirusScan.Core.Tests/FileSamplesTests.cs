//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.Text;
using AmigaVirusScan.Core;
using NUnit.Framework;
using RetroIO.Storage.Core;
using RetroIO.Storage.Local.Drivers;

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
    }

    private void Check(XvsLibrary library, string name, byte[] content)
    {
        _files++;
        string answer;
        try
        {
            FileCheck check = library.CheckFile(content);
            answer = check.Kind + "\t" + content.Length + "\t" + name + "\t" + check.Name;
        }
        catch (VirusLibraryException error)
        {
            _stopped++;
            answer = "STOPPED\t" + content.Length + "\t" + name + "\t" + error.Message;
        }

        _lines.Append(DiskReport.Visible(answer.Replace('\t', '|'))).Append('\n');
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
