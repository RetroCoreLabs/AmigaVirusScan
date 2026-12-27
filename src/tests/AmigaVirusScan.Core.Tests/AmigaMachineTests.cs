//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// The emulated Amiga and the way the library is loaded and called, with the small library of
/// <see cref="TestLibrary"/>.
/// </summary>
[TestFixture]
public sealed class AmigaMachineTests
{
    [Test]
    public void A_library_is_loaded_started_and_asked()
    {
        XvsLibrary library = new(TestLibrary.Build());

        Assert.That(library.Version, Is.EqualTo("test 1.0"));
        Assert.That(library.CheckFile([6, 1, 2]), Is.EqualTo(new FileCheck(AmigaFileKind.LinkVirus, "Test Virus")));
        Assert.That(library.CheckFile([3, 1, 2]).IsVirus, Is.False);
        Assert.That(library.CheckBootBlock(TestBlocks.Bootable([4])).IsVirus, Is.True);
        Assert.That(library.CheckBootBlock(TestBlocks.Bootable([0])).IsVirus, Is.False);
    }

    [Test]
    public void Nothing_of_a_longer_file_is_left_for_the_next_one()
    {
        XvsLibrary library = new(TestLibrary.Build());
        library.CheckFile([5, 5, 5, 5]);

        // The test library reads the first byte also when the file has none.
        Assert.That(library.CheckFile([]).Kind, Is.EqualTo(AmigaFileKind.None));
    }

    [Test]
    public void A_library_whose_own_test_fails_is_refused()
        => Assert.That(() => new XvsLibrary(TestLibrary.Build(selfTest: false)), Throws.TypeOf<VirusLibraryException>().With.Message.Contains("damaged or was changed"));

    [TestCase(TestLibrary.LoopByte, "did not finish")]
    [TestCase(TestLibrary.UnknownCallByte, "exec.library, call -60")]
    [TestCase(TestLibrary.CrashByte, "IllegalInstruction")]
    public void After_a_file_that_stops_the_library_the_next_one_is_checked(byte first, string message)
    {
        XvsLibrary library = new(TestLibrary.Build(), limit: 100_000);

        Assert.That(() => library.CheckFile([first]), Throws.TypeOf<VirusLibraryException>().With.Message.Contains(message));
        Assert.That(library.CheckFile([5]).Kind, Is.EqualTo(AmigaFileKind.FileVirus));
    }

    [Test]
    public void A_file_that_is_no_library_is_refused_at_every_length()
    {
        byte[] whole = TestLibrary.Build();
        for (int length = 0; length < whole.Length; length++)
        {
            byte[] cut = whole.AsSpan(0, length).ToArray();
            Assert.That(() => new XvsLibrary(cut), Throws.TypeOf<VirusLibraryException>(), "cut at " + length);
        }
    }

    [Test]
    public void Memory_that_comes_back_is_used_again()
    {
        AmigaHeap heap = new(0x1000, 0x2000);
        uint first = heap.Allocate(100);
        uint second = heap.Allocate(200);
        uint third = heap.Allocate(300);
        Assert.That(first, Is.EqualTo(0x1000));
        Assert.That(second, Is.EqualTo(0x1000 + 104), "sizes go up to the next 8 bytes");

        Assert.That(heap.Release(first), Is.True);
        Assert.That(heap.Release(third), Is.True);
        Assert.That(heap.Release(second), Is.True);
        Assert.That(heap.Release(second), Is.False, "twice");
        Assert.That(heap.Used, Is.Zero);

        // All pieces are joined again: the whole heap fits in one piece, and one byte more does not.
        Assert.That(heap.Allocate(0x1001), Is.Zero);
        Assert.That(heap.Allocate(0x1000), Is.EqualTo(0x1000));
    }
}
