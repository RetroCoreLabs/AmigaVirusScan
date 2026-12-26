//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using NUnit.Framework;

namespace AmigaVirusScan.Core.Tests;

[TestFixture]
public sealed class BootCodeAnalyzerTests
{
    [Test]
    public void The_standard_boot_blocks_show_no_virus_behaviour()
    {
        BootCodeAnalysis oneX = BootCodeAnalyzer.Analyze(StandardBootBlocks.Build(StandardBootKind.Kickstart1x, 0));
        BootCodeAnalysis twoX = BootCodeAnalyzer.Analyze(StandardBootBlocks.Build(StandardBootKind.Kickstart2x, 1));

        Assert.That(oneX.Findings, Is.Empty);
        Assert.That(twoX.Findings, Is.Empty);
        Assert.That(oneX.LooksLikeVirus, Is.False);
    }

    [Test]
    public void Setting_CoolCapture_with_an_immediate_address_is_seen_at_its_offset()
    {
        // move.l #$0007EC00,$002E(a6)
        BootCodeAnalysis analysis = Analyze([0x2D, 0x7C, 0x00, 0x07, 0xEC, 0x00, 0x00, 0x2E]);

        Assert.That(analysis.SurvivesReset, Is.True);
        Assert.That(analysis.Findings, Has.Count.EqualTo(1));
        Assert.That(analysis.Findings[0], Is.EqualTo(new BootCodeFinding(BootCodeFindingKind.SetsCoolCapture, 12)));
    }

    [Test]
    public void Setting_CoolCapture_from_an_address_register_is_seen()
    {
        // move.l a1,$002E(a6): no extension word for the source, the displacement follows at once.
        BootCodeAnalysis analysis = Analyze([0x2D, 0x49, 0x00, 0x2E]);

        Assert.That(Saw(analysis, BootCodeFindingKind.SetsCoolCapture), Is.True);
    }

    [Test]
    public void Setting_KickTagPtr_through_another_base_register_is_seen()
    {
        // move.l a0,$0226(a1): exec base need not be in a6.
        BootCodeAnalysis analysis = Analyze([0x23, 0x48, 0x02, 0x26]);

        Assert.That(Saw(analysis, BootCodeFindingKind.SetsKickTagPtr), Is.True);
        Assert.That(analysis.SurvivesReset, Is.True);
    }

    [Test]
    public void ColdCapture_and_WarmCapture_are_reported_but_do_not_count_as_surviving_a_reset()
    {
        // move.l a0,$002A(a6) ; move.l a0,$0032(a6). Measured as too weak to tell a virus from
        // harmless code, so they are shown and nothing more.
        BootCodeAnalysis analysis = Analyze([0x2D, 0x48, 0x00, 0x2A, 0x2D, 0x48, 0x00, 0x32]);

        Assert.That(Saw(analysis, BootCodeFindingKind.SetsColdCapture), Is.True);
        Assert.That(Saw(analysis, BootCodeFindingKind.SetsWarmCapture), Is.True);
        Assert.That(analysis.SurvivesReset, Is.False);
    }

    [Test]
    public void Clearing_CoolCapture_is_a_virus_killer_mark_not_a_virus_mark()
    {
        // clr.l $002E(a6)
        BootCodeAnalysis analysis = Analyze([0x42, 0xAE, 0x00, 0x2E]);

        Assert.That(Saw(analysis, BootCodeFindingKind.ClearsResetVector), Is.True);
        Assert.That(analysis.SurvivesReset, Is.False);
    }

    [Test]
    public void Overwriting_the_DoIO_address_is_seen()
    {
        // move.l a0,-454(a6)
        BootCodeAnalysis analysis = Analyze([0x2D, 0x48, 0xFE, 0x3A]);

        Assert.That(Saw(analysis, BootCodeFindingKind.PatchesDoIO), Is.True);
        Assert.That(analysis.Spreads, Is.True);
    }

    [Test]
    public void Overwriting_another_library_address_is_reported_separately()
    {
        // move.l a0,-196(a6): the address field of the entry at -198. Reported, but not counted
        // as "can change disks".
        BootCodeAnalysis analysis = Analyze([0x2D, 0x48, 0xFF, 0x3C]);

        Assert.That(Saw(analysis, BootCodeFindingKind.PatchesLibraryVector), Is.True);
        Assert.That(analysis.Spreads, Is.False);
    }

    [Test]
    public void A_negative_displacement_that_is_not_an_address_field_is_ignored()
    {
        // move.l a0,-200(a6): -200 is inside a jump-table entry, not at the start of its address.
        BootCodeAnalysis analysis = Analyze([0x2D, 0x48, 0xFF, 0x38]);

        Assert.That(analysis.Findings, Is.Empty);
    }

    [TestCase((byte)0x00, (byte)0x03, BootCodeFindingKind.WritesToDisk)]
    [TestCase((byte)0x80, (byte)0x03, BootCodeFindingKind.WritesToDisk)]
    [TestCase((byte)0x00, (byte)0x0B, BootCodeFindingKind.FormatsDisk)]
    public void A_disk_write_or_format_command_is_seen(byte high, byte low, BootCodeFindingKind expected)
    {
        // move.w #command,$001C(a1)
        BootCodeAnalysis analysis = Analyze([0x33, 0x7C, high, low, 0x00, 0x1C]);

        Assert.That(Saw(analysis, expected), Is.True);
        Assert.That(analysis.Spreads, Is.True);
    }

    [Test]
    public void A_disk_read_command_is_not_a_finding()
    {
        // move.w #2,$001C(a1): CMD_READ, what every loader does.
        BootCodeAnalysis analysis = Analyze([0x33, 0x7C, 0x00, 0x02, 0x00, 0x1C]);

        Assert.That(analysis.Findings, Is.Empty);
    }

    [Test]
    public void Calling_DoIO_is_reported_but_is_not_virus_behaviour()
    {
        BootCodeAnalysis analysis = Analyze(TestBlocks.LoaderCode);

        Assert.That(Saw(analysis, BootCodeFindingKind.CallsDoIO), Is.True);
        Assert.That(analysis.LooksLikeVirus, Is.False);
    }

    [Test]
    public void Both_behaviours_together_look_like_a_virus()
    {
        BootCodeAnalysis analysis = Analyze(TestBlocks.VirusLikeCode);

        Assert.That(analysis.SurvivesReset, Is.True);
        Assert.That(analysis.Spreads, Is.True);
        Assert.That(analysis.LooksLikeVirus, Is.True);
    }

    [Test]
    public void Findings_come_in_offset_order()
    {
        BootCodeAnalysis analysis = Analyze(TestBlocks.VirusLikeCode);

        Assert.That(analysis.Findings[0].Kind, Is.EqualTo(BootCodeFindingKind.SetsCoolCapture));
        Assert.That(analysis.Findings[0].Offset, Is.EqualTo(12));
        Assert.That(analysis.Findings[1].Kind, Is.EqualTo(BootCodeFindingKind.PatchesDoIO));
        Assert.That(analysis.Findings[1].Offset, Is.EqualTo(20));
    }

    [Test]
    public void Every_finding_kind_has_a_description_of_its_own()
    {
        BootCodeFindingKind[] kinds = Enum.GetValues<BootCodeFindingKind>();
        for (int i = 0; i < kinds.Length; i++)
        {
            Assert.That(BootCodeAnalyzer.Describe(kinds[i]), Is.Not.EqualTo(kinds[i].ToString()), kinds[i].ToString());
        }
    }

    private static BootCodeAnalysis Analyze(ReadOnlySpan<byte> code) => BootCodeAnalyzer.Analyze(TestBlocks.Bootable(code));

    private static bool Saw(BootCodeAnalysis analysis, BootCodeFindingKind kind)
    {
        for (int i = 0; i < analysis.Findings.Count; i++)
        {
            if (analysis.Findings[i].Kind == kind)
            {
                return true;
            }
        }

        return false;
    }
}
