//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// The links from a virus to its page in the Amiga Virus Encyclopedia.
/// </summary>
[TestFixture]
public sealed class VirusPagesTests
{
    [TestCase("SCA Virus", "txt/sca.htm")]
    [TestCase("Byte Bandit.Forpib [Digital Age] Virus", "txt/bb-forpib-digital.htm")]
    [TestCase("CCCP Virus", "txt/cccp.htm")]
    [TestCase("Revenge Bootloader", "txt/revenge-bootloader.htm")]
    public void A_boot_block_virus_has_its_page(string name, string page)
    {
        VirusPage found = VirusPages.OfBootBlock(name);

        Assert.That(found.Address, Is.EqualTo("https://vht-dk.dk/amiga/desc/" + page));
        Assert.That(found.IsOwnPage, Is.True);
    }

    [TestCase("Saddam 1", "txt/diskvalidator.htm")]
    [TestCase("Butonic 3.00", "txt/butonic300.htm")]
    [TestCase("BGS9", "txt/bgs9-1.htm")]
    public void A_virus_in_a_file_has_its_page(string name, string page)
        => Assert.That(VirusPages.OfFile(name).Address, Is.EqualTo("https://vht-dk.dk/amiga/desc/" + page));

    [Test]
    public void A_virus_without_a_page_leads_to_the_index()
    {
        VirusPage page = VirusPages.OfFile("No Such Virus");

        Assert.That(page.Address, Is.EqualTo(VirusPages.Index));
        Assert.That(page.IsOwnPage, Is.False);
    }

    // The list is made for the names of the boot block database, so a name in it that the database does not have means
    // that one of the two was changed without the other. Names of the virus library cannot be checked here.
    [Test]
    public void The_database_and_the_list_fit_together()
    {
        BootBlockDatabase database = BootBlockDatabase.LoadEmbedded();
        IReadOnlyList<KnownBootBlock> entries = database.Entries;
        int withPage = 0;
        int viruses = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            if (entries[i].IsVirus)
            {
                viruses++;
                VirusPage page = VirusPages.OfBootBlock(entries[i].Name);
                Assert.That(Uri.TryCreate(page.Address, UriKind.Absolute, out Uri? address) && address.Scheme == "https", Is.True, page.Address);
                withPage += page.IsOwnPage ? 1 : 0;
            }
        }

        TestContext.Out.WriteLine(withPage + " of " + viruses + " boot block viruses have a page");
        Assert.That(withPage, Is.GreaterThan(viruses / 2));
    }
}
