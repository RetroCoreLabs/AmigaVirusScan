//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.IO;
using System.Text;

namespace AmigaVirusScan.Core.Tests;

/// <summary>
/// Builds boot blocks, disk images and database files for the tests.
/// </summary>
internal static class TestBlocks
{
    /// <summary>
    /// A bootable block (DOS signature, right checksum) whose code is the given bytes at offset 12.
    /// </summary>
    public static byte[] Bootable(ReadOnlySpan<byte> code, byte flags = 0)
    {
        byte[] block = new byte[BootBlock.Size];
        block[0] = (byte)'D';
        block[1] = (byte)'O';
        block[2] = (byte)'S';
        block[3] = flags;
        code.CopyTo(block.AsSpan(BootBlock.CodeOffset));
        BootBlock.WriteChecksum(block);
        return block;
    }

    /// <summary>
    /// Boot code that does both things a virus does, written out by hand:
    /// <c>move.l #$7EC00,$2E(a6)</c> (sets CoolCapture) and <c>move.l a0,-454(a6)</c> (overwrites
    /// the DoIO address), then <c>rts</c>.
    /// </summary>
    public static ReadOnlySpan<byte> VirusLikeCode =>
    [
        0x2D, 0x7C, 0x00, 0x07, 0xEC, 0x00, 0x00, 0x2E, // move.l #$0007EC00,$002E(a6)
        0x2D, 0x48, 0xFE, 0x3A,                         // move.l a0,-454(a6)
        0x4E, 0x75,                                     // rts
    ];

    /// <summary>
    /// Boot code that only loads from disk: <c>jsr -456(a6)</c> (DoIO) and <c>rts</c>.
    /// </summary>
    public static ReadOnlySpan<byte> LoaderCode =>
    [
        0x4E, 0xAE, 0xFE, 0x38, // jsr -456(a6)
        0x4E, 0x75,             // rts
    ];

    /// <summary>
    /// A double density disk image (901,120 bytes) with the given boot block. Every other block is
    /// filled with a pattern that depends on its position, so a test can tell if any byte outside
    /// the boot block changed.
    /// </summary>
    public static byte[] DiskImage(ReadOnlySpan<byte> bootBlock)
    {
        byte[] image = new byte[AdfImage.DoubleDensitySize];
        for (int i = BootBlock.Size; i < image.Length; i++)
        {
            image[i] = (byte)((i * 31) ^ (i >> 9));
        }

        bootBlock.CopyTo(image);
        return image;
    }

    /// <summary>
    /// Wraps database records in the brainfile.xml root element.
    /// </summary>
    public static Stream BrainFile(string records) =>
        Xml("<?xml version=\"1.0\" encoding=\"Windows-1252\" standalone=\"yes\"?>\n<Bootblocks>\n" + records + "</Bootblocks>");

    /// <summary>
    /// Wraps database records in the searchbrain.xml root element.
    /// </summary>
    public static Stream SearchFile(string records) =>
        Xml("<?xml version=\"1.0\" encoding=\"Windows-1252\" standalone=\"yes\"?><SBBootblocks>\n" + records + "</SBBootblocks>");

    /// <summary>
    /// One database record in the layout of the real files.
    /// </summary>
    public static string Record(string name, string recog, string classCode, string crc) =>
        "  <Bootblock>\n    <Name>" + name + "</Name>\n    "
        + (recog.Length == 0 ? "<Recog />" : "<Recog>" + recog + "</Recog>")
        + "\n    <Class>" + classCode + "</Class>\n    <KS>KS1.3</KS>\n    <Bootable>True</Bootable>\n    <Data>False</Data>\n"
        + (crc.Length == 0 ? string.Empty : "    <CRC>" + crc + "</CRC>\n")
        + "  </Bootblock>\n";

    private static MemoryStream Xml(string text) => new(Encoding.ASCII.GetBytes(text), writable: false);
}
