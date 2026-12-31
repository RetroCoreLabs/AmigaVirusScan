//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core;

/// <summary>
/// What a change to the files on a disk image gave.
/// </summary>
/// <param name="BackupPath">
/// Where the image as it was is kept; <see langword="null"/> when an earlier one is kept already.
/// </param>
/// <param name="Fingerprint">
/// The SHA-256 of the changed image. Given to the next change, it tells that nothing else has changed the image since.
/// </param>
public sealed record DiskChangeResult(string? BackupPath, byte[] Fingerprint);

/// <summary>
/// Renames and deletes files on a disk image, a floppy or a hard disk.
/// </summary>
/// <remarks>
/// The work is done in a copy, as in <see cref="FileRepairer"/>: every other file is compared before the copy takes the
/// image's place. The image from before the first of a row of changes is kept beside it.
/// </remarks>
public static class DiskFileChanger
{
    /// <summary>
    /// Added to the name of the image for the copy of how it was before the change.
    /// </summary>
    public const string BackupSuffix = ".before-change.bak";

    /// <summary>
    /// Gives a file another name. It stays in its folder.
    /// </summary>
    /// <param name="imagePath">
    /// The disk image.
    /// </param>
    /// <param name="file">
    /// The path of the file on the Amiga disk.
    /// </param>
    /// <param name="newName">
    /// The new name, without a folder.
    /// </param>
    /// <param name="keptFor">
    /// The fingerprint from the last change when the image from before it is kept; empty for the first change. When the
    /// image is still that one, it is not kept again.
    /// </param>
    /// <returns>
    /// Where the old image is, and the fingerprint of the new one.
    /// </returns>
    /// <exception cref="RepairException">
    /// The name cannot be used, or the image cannot be changed. The image is unchanged.
    /// </exception>
    /// <exception cref="IOException">
    /// There is a file with that name already, or a file could not be read or written. The image is unchanged.
    /// </exception>
    public static DiskChangeResult Rename(string imagePath, string file, string newName, byte[] keptFor)
    {
        ArgumentNullException.ThrowIfNull(imagePath);
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(newName);
        ArgumentNullException.ThrowIfNull(keptFor);

        // A / would move the file to another folder, and a : ends the name of a disk.
        if (newName.Length == 0 || newName.AsSpan().ContainsAny('/', ':'))
        {
            throw new RepairException("A name on an Amiga disk cannot be empty or have a / or : in it.");
        }

        string folder = file.Substring(0, file.LastIndexOf('/') + 1);
        if (file.Substring(folder.Length) == newName)
        {
            throw new RepairException("The file has that name already.");
        }

        try
        {
            return Change(
                imagePath,
                disk => disk.RenameFile(file, folder + newName),
                (before, after) => FileRepairer.Compare(before, after, [], (file, newName)),
                keptFor);
        }
        catch (ArgumentException error)
        {
            // The file system says so of a name that is too long or has a character it cannot store.
            throw new RepairException("This name cannot be used on the disk: " + error.Message);
        }
    }

    /// <summary>
    /// Deletes files, also those that are protected against it.
    /// </summary>
    /// <param name="imagePath">
    /// The disk image.
    /// </param>
    /// <param name="files">
    /// The paths of the files on the Amiga disk.
    /// </param>
    /// <param name="keptFor">
    /// The same as for <see cref="Rename"/>.
    /// </param>
    /// <returns>
    /// Where the old image is, and the fingerprint of the new one.
    /// </returns>
    /// <exception cref="RepairException">
    /// The image cannot be changed. It is unchanged.
    /// </exception>
    /// <exception cref="IOException">
    /// A file is not there or has links to it, or a file could not be read or written. The image is unchanged.
    /// </exception>
    public static DiskChangeResult Delete(string imagePath, IReadOnlyList<string> files, byte[] keptFor)
    {
        ArgumentNullException.ThrowIfNull(imagePath);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(keptFor);

        Dictionary<string, byte[]?> gone = new(StringComparer.Ordinal);
        for (int i = 0; i < files.Count; i++)
        {
            gone[files[i]] = null;
        }

        return Change(
            imagePath,
            disk =>
            {
                for (int i = 0; i < files.Count; i++)
                {
                    FileRepairer.Allow(disk, files[i], AmigaFloppyDriver.DeleteKey);
                    disk.DeleteFile(files[i]);
                }
            },
            (before, after) => FileRepairer.Compare(before, after, gone, null),
            keptFor);
    }

    private static DiskChangeResult Change(string imagePath, FileRepairer.DiskChange change, FileRepairer.DiskCheck check, byte[] keptFor)
    {
        // Behind a link the file itself is changed; the link stays a link.
        string path = File.ResolveLinkTarget(imagePath, returnFinalTarget: true)?.FullName ?? imagePath;
        bool keep = keptFor.Length == 0 || !Fingerprint(path).AsSpan().SequenceEqual(keptFor);

        // No file has a number of none, so blocks that the Saddam virus scrambled stay as they are.
        string? backup = FileRepairer.ChangeImage(path, [], change, check, keep ? BackupSuffix : null, out _);
        return new DiskChangeResult(backup, Fingerprint(path));
    }

    private static byte[] Fingerprint(string path)
    {
        using FileStream image = FileOpener.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return SHA256.HashData(image);
    }
}
