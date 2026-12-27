//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.Text;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// The real xvs.library 33.49, unchanged, in the emulated 68020.
/// </summary>
/// <remarks>
/// The library is not part of this repository. Set the environment variable
/// AMIGAVIRUSSCAN_VIRUS_LIBRARY to a folder with the package <c>xvslibrary.lha</c> from Aminet; without it
/// these tests skip themselves. The expected numbers were first measured with another 68020 emulator
/// (Musashi, through the Python package machine68k), so a pass means that two processors agree.
/// </remarks>
[TestFixture]
public sealed class XvsLibraryTests
{
    private const string FolderVariable = "AMIGAVIRUSSCAN_VIRUS_LIBRARY";
    private const string SamplesVariable = "AMIGAVIRUSSCAN_TEST_DATA";

    [Test]
    public void It_starts_and_lists_883_viruses()
    {
        XvsLibrary library = Open();

        Assert.That(library.Version, Does.StartWith("xvs 33.49"));
        Assert.That(library.VirusNames(VirusListKind.Boot), Has.Length.EqualTo(379).And.Contains("SCA"));
        Assert.That(library.VirusNames(VirusListKind.File), Has.Length.EqualTo(382));
        Assert.That(library.VirusNames(VirusListKind.Link), Has.Length.EqualTo(107));
        Assert.That(library.VirusNames(VirusListKind.Data), Has.Length.EqualTo(15));
    }

    [Test]
    public void It_tells_a_text_a_program_and_a_test_virus_apart_and_gives_its_memory_back()
    {
        XvsLibrary library = Open();

        // The harmless test file of the antivirus industry (EICAR). In two parts, or the virus scanner
        // of the computer that builds this would take this source file for it.
        byte[] eicar = Encoding.ASCII.GetBytes("X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*");
        byte[] program = TestLibrary.Build();

        Assert.That(library.CheckFile("hello world, plain text"u8).Kind, Is.EqualTo(AmigaFileKind.Data));
        uint used = library.MemoryUsed;
        for (int i = 0; i < 50; i++)
        {
            Assert.That(library.CheckFile(program).Kind, Is.EqualTo(AmigaFileKind.Program));
            Assert.That(library.CheckFile(eicar), Is.EqualTo(new FileCheck(AmigaFileKind.DataVirus, "EICAR AV-Testfile")));
        }

        Assert.That(library.MemoryUsed, Is.EqualTo(used));
    }

    [Test]
    public void It_calls_423_of_the_3564_sample_boot_blocks_a_virus()
    {
        XvsLibrary library = Open();
        string? samples = Environment.GetEnvironmentVariable(SamplesVariable);
        if (string.IsNullOrEmpty(samples) || !Directory.Exists(samples))
        {
            Assert.Ignore("Set " + SamplesVariable + " to the folder with the sample boot blocks (*.abb) to run this test.");
        }

        string[] files = Directory.GetFiles(samples!, "*.abb");
        int viruses = 0;
        byte[] block = new byte[BootBlock.Size];
        for (int i = 0; i < files.Length; i++)
        {
            byte[] file = File.ReadAllBytes(files[i]);
            block.AsSpan().Clear();
            file.AsSpan(0, Math.Min(file.Length, block.Length)).CopyTo(block);
            if (library.CheckBootBlock(block).IsVirus)
            {
                viruses++;
            }
        }

        Assert.That(files, Has.Length.EqualTo(3564));
        Assert.That(viruses, Is.EqualTo(423));
    }

    internal static XvsLibrary Open()
    {
        string? folder = Environment.GetEnvironmentVariable(FolderVariable);
        if (string.IsNullOrEmpty(folder) || !XvsPackage.IsIn(folder))
        {
            Assert.Ignore("Set " + FolderVariable + " to a folder with " + XvsPackage.FileName + " (" + XvsPackage.Page + ") to run this test.");
        }

        return XvsPackage.Open(folder!);
    }
}
