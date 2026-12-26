//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Globalization;
using System.IO;

namespace AmigaVirusScan.Core;

/// <summary>
/// What to put in place of the present boot block.
/// </summary>
public enum RepairAction
{
    /// <summary>
    /// Write one of Commodore's standard boot blocks. The disk boots into AmigaDOS (its startup-sequence).
    /// </summary>
    InstallStandard = 0,

    /// <summary>
    /// Write a boot block with no code. The disk no longer boots, but AmigaDOS still reads it.
    /// </summary>
    MakeNotBootable,

    /// <summary>
    /// Write a boot block taken from a 1024-byte file (a backup, or a game's original loader).
    /// </summary>
    WriteFromFile,
}

/// <summary>
/// How a repair is to be done.
/// </summary>
public sealed class RepairOptions
{
    /// <summary>
    /// What to write. The default installs a standard boot block.
    /// </summary>
    public RepairAction Action { get; init; } = RepairAction.InstallStandard;

    /// <summary>
    /// Which standard boot code to install. <see cref="StandardBootKind.None"/> (the default)
    /// picks by file system: the 1.x code for an Old File System disk (flags 0), the 2.x code for
    /// every other.
    /// </summary>
    public StandardBootKind BootCode { get; init; } = StandardBootKind.None;

    /// <summary>
    /// The file system flags byte to write at offset 3, or <see langword="null"/> (the default) to
    /// keep the one the disk has.
    /// </summary>
    public byte? FileSystemFlags { get; init; }

    /// <summary>
    /// For <see cref="RepairAction.WriteFromFile"/>: the 1024-byte file to write.
    /// </summary>
    public string? BootBlockFile { get; init; }

    /// <summary>
    /// <see langword="true"/> (the default) to save the present boot block in a file beside the
    /// image before anything is written.
    /// </summary>
    public bool Backup { get; init; } = true;
}

/// <summary>
/// What a repair did.
/// </summary>
public sealed class RepairResult
{
    internal RepairResult(string summary, string? backupPath, byte[] oldBootBlock, byte[] newBootBlock)
    {
        Summary = summary;
        BackupPath = backupPath;
        OldBootBlock = oldBootBlock;
        NewBootBlock = newBootBlock;
    }

    /// <summary>
    /// One sentence that says what was written.
    /// </summary>
    public string Summary { get; }

    /// <summary>
    /// The file the old boot block was saved in, or <see langword="null"/> when no backup was asked for.
    /// </summary>
    public string? BackupPath { get; }

    /// <summary>
    /// The 1024 bytes that were on the disk before.
    /// </summary>
    public byte[] OldBootBlock { get; }

    /// <summary>
    /// The 1024 bytes that are on the disk now.
    /// </summary>
    public byte[] NewBootBlock { get; }
}

/// <summary>
/// Thrown when a repair cannot be done as asked. Nothing has been written when this is thrown.
/// </summary>
public sealed class RepairException : Exception
{
    /// <summary>
    /// Creates the exception with a message that says what stops the repair.
    /// </summary>
    /// <param name="message">
    /// What stops the repair, in words for the user.
    /// </param>
    public RepairException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Removes a boot block virus by replacing the boot block.
/// </summary>
/// <remarks>
/// <para>
/// A boot block virus IS the boot block: when it infected the disk it wrote its own 1024 bytes
/// over whatever was there. So the cure is to write a good boot block over the virus. Only the
/// first 1024 bytes of the image file change; the files on the disk are not touched.
/// </para>
/// <para>What this can and cannot give back:</para>
///  - A normal AmigaDOS disk (Workbench, a utility disk, anything that starts through its startup-sequence)
///    is fully restored by a standard boot block, because that is what it had before the virus.
///  - A disk that had its OWN boot code (many games and demos load themselves from the boot block) lost
///    that code when the virus overwrote it. The virus can be removed, but the original loader is not on
///    the disk any more; it has to come from a clean copy of the same disk
///    (<see cref="RepairAction.WriteFromFile"/>).
///  - Blocks that Lamer Exterminator overwrote with its name are lost. Replacing the boot block stops
///    further damage but does not bring those blocks back.
/// <para>The steps, in order: build the new 1024 bytes in memory; save the old boot block to a
/// backup file; write the new bytes to offset 0 of the image file; read them back and compare.</para>
/// </remarks>
public static class BootBlockRepairer
{
    /// <summary>
    /// The ending added to the image file's name for the backup of its old boot block.
    /// </summary>
    public const string BackupSuffix = ".bootblock.bak";

    /// <summary>
    /// Replaces the boot block of an image file.
    /// </summary>
    /// <param name="image">
    /// The loaded image; its file is changed.
    /// </param>
    /// <param name="options">
    /// What to write and whether to keep a backup.
    /// </param>
    /// <returns>
    /// What was done.
    /// </returns>
    /// <exception cref="RepairException">
    /// The repair cannot be done as asked; nothing was written.
    /// </exception>
    /// <exception cref="IOException">
    /// The backup or the image could not be written.
    /// </exception>
    public static RepairResult Repair(AdfImage image, RepairOptions options)
    {
        ArgumentNullException.ThrowIfNull(image);
        ArgumentNullException.ThrowIfNull(options);

        if (image.Container != AdfContainer.Plain)
        {
            throw new RepairException("The image is gzip-compressed. Unpack it to a plain .adf file first; only plain ADF files are changed.");
        }

        byte[] oldBlock = image.BootBlockBytes.ToArray();
        byte[] newBlock = BuildNewBlock(oldBlock, options, out string summary);

        string? backupPath = null;
        if (options.Backup)
        {
            backupPath = WriteBackup(image.Path, oldBlock);
        }

        image.WriteBootBlock(newBlock);
        return new RepairResult(summary, backupPath, oldBlock, newBlock);
    }

    /// <summary>
    /// Builds the boot block a repair would write, without writing anything. Lets a program show
    /// the user what will happen first.
    /// </summary>
    /// <param name="currentBootBlock">
    /// The 1024 bytes on the disk now.
    /// </param>
    /// <param name="options">
    /// What to write.
    /// </param>
    /// <param name="summary">
    /// One sentence that says what the new block is.
    /// </param>
    /// <returns>
    /// The new 1024-byte boot block.
    /// </returns>
    /// <exception cref="RepairException">
    /// The repair cannot be done as asked.
    /// </exception>
    public static byte[] BuildNewBlock(ReadOnlySpan<byte> currentBootBlock, RepairOptions options, out string summary)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (currentBootBlock.Length != BootBlock.Size)
        {
            throw new ArgumentException("A boot block is exactly 1024 bytes.", nameof(currentBootBlock));
        }

        switch (options.Action)
        {
            case RepairAction.InstallStandard:
            {
                byte flags = ResolveFlags(currentBootBlock, options);
                StandardBootKind kind = options.BootCode;
                if (kind == StandardBootKind.None)
                {
                    // An Old File System floppy is what Kickstart 1.x made, and its Install wrote
                    // the 1.x code. Every other file system needs Kickstart 2.0 or later anyway,
                    // so it gets the 2.x code.
                    kind = flags == 0 ? StandardBootKind.Kickstart1x : StandardBootKind.Kickstart2x;
                }

                summary = string.Format(
                    CultureInfo.InvariantCulture,
                    "Installed the standard {0} boot block (file system flags {1}).",
                    kind == StandardBootKind.Kickstart1x ? "Kickstart 1.x" : "Kickstart 2.x",
                    flags);
                return StandardBootBlocks.Build(kind, flags);
            }

            case RepairAction.MakeNotBootable:
            {
                byte flags = ResolveFlags(currentBootBlock, options);
                summary = string.Format(
                    CultureInfo.InvariantCulture,
                    "Removed all boot code; the disk no longer boots (file system flags {0}).",
                    flags);
                return StandardBootBlocks.BuildNotBootable(flags);
            }

            case RepairAction.WriteFromFile:
            {
                if (string.IsNullOrEmpty(options.BootBlockFile))
                {
                    throw new RepairException("No boot block file was named.");
                }

                byte[] fromFile = FileOpener.ReadAllBytes(options.BootBlockFile);
                if (fromFile.Length != BootBlock.Size)
                {
                    throw new RepairException(string.Format(
                        CultureInfo.InvariantCulture,
                        "The boot block file holds {0:N0} bytes. A boot block is exactly 1,024 bytes.",
                        fromFile.Length));
                }

                summary = "Wrote the boot block from " + Path.GetFileName(options.BootBlockFile) + "."
                    + (BootBlock.IsBootable(fromFile) ? string.Empty : " Note: that block is not bootable (no DOS signature or wrong checksum).");
                return fromFile;
            }

            default:
                throw new RepairException("Unknown repair action " + options.Action + ".");
        }
    }

    /// <summary>
    /// Picks the file system flags for the new block: the ones asked for, or the ones on the disk.
    /// </summary>
    /// <remarks>
    /// The flags byte tells AmigaDOS how to read the whole disk. Writing the wrong one makes a good
    /// disk unreadable, so when the present block does not say (no DOS signature, or a value
    /// AmigaDOS floppies do not use), the repair stops and asks instead of guessing.
    /// </remarks>
    private static byte ResolveFlags(ReadOnlySpan<byte> currentBootBlock, RepairOptions options)
    {
        if (options.FileSystemFlags is byte asked)
        {
            if (asked > 7)
            {
                throw new RepairException("File system flags must be 0 to 7.");
            }

            return asked;
        }

        if (!BootBlock.HasDosSignature(currentBootBlock))
        {
            throw new RepairException(
                "The boot block does not start with DOS, so it does not say which file system the disk uses. "
                + "Name it yourself (0 = Old File System, 1 = Fast File System). If the disk is not an AmigaDOS disk at all, a standard boot block will not make it work.");
        }

        byte flags = currentBootBlock[BootBlock.FlagsOffset];
        if (flags > 7)
        {
            throw new RepairException(string.Format(
                CultureInfo.InvariantCulture,
                "The file system flags byte on the disk is ${0:X2}, which no AmigaDOS floppy uses. Name the flags yourself (0 = Old File System, 1 = Fast File System).",
                flags));
        }

        return flags;
    }

    /// <summary>
    /// Saves the old boot block beside the image as "name.adf.bootblock.bak", or with a number
    /// added when that file is already there. An earlier backup is never overwritten.
    /// </summary>
    private static string WriteBackup(string imagePath, byte[] oldBlock)
    {
        for (int attempt = 0; attempt < 1000; attempt++)
        {
            string candidate = attempt == 0
                ? imagePath + BackupSuffix
                : imagePath + BackupSuffix + "." + attempt.ToString(CultureInfo.InvariantCulture);
            try
            {
                // CreateNew fails when the file exists, so two repairs can never share a backup.
                using FileStream stream = FileOpener.Open(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                stream.Write(oldBlock);
                stream.Flush(flushToDisk: true);
                return candidate;
            }
            catch (IOException) when (File.Exists(candidate))
            {
                // That name is taken by an earlier backup; try the next number.
            }
        }

        throw new IOException("Could not find a free name for the boot block backup beside " + imagePath + ".");
    }
}
