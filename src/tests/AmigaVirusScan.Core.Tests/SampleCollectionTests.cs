//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.IO;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Runs the scanner over a folder of real boot blocks: the 3,564 sample files (*.abb, 1024 bytes
/// each) of Amiga Bootblock Reader, from the folder bin/Debug/net472/Bootblocks of its repository
/// at commit 0990f4ca7a8e.
/// </summary>
/// <remarks>
/// The samples include live viruses and are not part of this repository. Set the environment
/// variable AMIGAVIRUSSCAN_TEST_DATA to the folder that holds them; without it these tests skip
/// themselves. The expected numbers were first measured with a separate script written from the
/// original program's source, so a pass here means the C# matching agrees with that measurement.
/// </remarks>
[TestFixture]
public sealed class SampleCollectionTests
{
    private const string FolderVariable = "AMIGAVIRUSSCAN_TEST_DATA";

    [Test]
    public void The_database_names_3386_of_the_3564_samples()
    {
        string[] files = SampleFiles();
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();

        int named = 0;
        int viruses = 0;
        for (int i = 0; i < files.Length; i++)
        {
            DatabaseMatch? match = database.Identify(File.ReadAllBytes(files[i]));
            if (match is DatabaseMatch known)
            {
                named++;
                if (known.Entry.IsVirus)
                {
                    viruses++;
                }
            }
        }

        Assert.That(files, Has.Length.EqualTo(3564));
        Assert.That(named, Is.EqualTo(3386));
        Assert.That(viruses, Is.EqualTo(383));
    }

    [Test]
    public void The_behaviour_rule_flags_234_of_383_viruses_and_86_of_3003_others()
    {
        string[] files = SampleFiles();
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();

        int virusesFlagged = 0;
        int othersFlagged = 0;
        for (int i = 0; i < files.Length; i++)
        {
            byte[] block = File.ReadAllBytes(files[i]);
            DatabaseMatch? match = database.Identify(block);
            if (match is not DatabaseMatch known || !BootCodeAnalyzer.Analyze(block).LooksLikeVirus)
            {
                continue;
            }

            if (known.Entry.IsVirus)
            {
                virusesFlagged++;
            }
            else
            {
                othersFlagged++;
            }
        }

        Assert.That(virusesFlagged, Is.EqualTo(234));
        Assert.That(othersFlagged, Is.EqualTo(86));
    }

    [Test]
    public void Every_sample_the_database_calls_a_virus_gets_the_verdict_virus()
    {
        string[] files = SampleFiles();
        BootBlockScanner scanner = new();

        int verdictVirus = 0;
        for (int i = 0; i < files.Length; i++)
        {
            byte[] image = new byte[AdfImage.DoubleDensitySize];
            File.ReadAllBytes(files[i]).CopyTo(image, 0);
            if (scanner.Scan(AdfImage.FromBytes(files[i], image)).Verdict == ScanVerdict.Virus)
            {
                verdictVirus++;
            }
        }

        Assert.That(verdictVirus, Is.EqualTo(383));
    }

    /// <summary>
    /// Returns the sample files, or skips the test when the folder is not set up.
    /// </summary>
    private static string[] SampleFiles()
    {
        string? folder = Environment.GetEnvironmentVariable(FolderVariable);
        if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
        {
            Assert.Ignore("Set " + FolderVariable + " to the folder with the sample boot blocks (*.abb) to run this test.");
        }

        string[] files = Directory.GetFiles(folder!, "*.abb");
        Array.Sort(files, StringComparer.Ordinal);
        return files;
    }
}
