//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;

namespace AmigaVirusScan.Core;

/// <summary>
/// What the Amiga virus library says a file is. The numbers are the library's own (XVSFT_ in xvs.h).
/// </summary>
public enum AmigaFileKind
{
    /// <summary>
    /// The library gave no answer.
    /// </summary>
    None = 0,

    /// <summary>
    /// A file of no bytes.
    /// </summary>
    Empty = 1,

    /// <summary>
    /// Not a program, and no virus known in it.
    /// </summary>
    Data = 2,

    /// <summary>
    /// A program, and no virus known in it.
    /// </summary>
    Program = 3,

    /// <summary>
    /// Not a program, but a virus all the same: a script, or a boot block kept in a file.
    /// </summary>
    DataVirus = 4,

    /// <summary>
    /// The whole program is the virus or trojan.
    /// </summary>
    FileVirus = 5,

    /// <summary>
    /// A normal program that a virus has attached itself to.
    /// </summary>
    LinkVirus = 6,

    /// <summary>
    /// A disk image kept as a file, with a virus in its boot block. This number is not the library's: the
    /// boot block is judged by <see cref="BootBlockScanner"/>.
    /// </summary>
    BootBlockVirus = 100,
}

/// <summary>
/// The answer about one file.
/// </summary>
/// <param name="Kind">
/// What the file is.
/// </param>
/// <param name="Name">
/// The name of the virus, or a description of the file.
/// </param>
public readonly record struct FileCheck(AmigaFileKind Kind, string Name)
{
    /// <summary>
    /// <see langword="true"/> when the file is or holds a virus.
    /// </summary>
    public bool IsVirus => Kind is AmigaFileKind.DataVirus or AmigaFileKind.FileVirus or AmigaFileKind.LinkVirus or AmigaFileKind.BootBlockVirus;
}

/// <summary>
/// What came of taking a virus out of a file.
/// </summary>
/// <param name="Content">
/// The file without that virus, or <see langword="null"/> when it could not be taken out.
/// </param>
/// <param name="Virus">
/// The name of the virus.
/// </param>
/// <param name="Problem">
/// Why it could not be taken out; empty when it was.
/// </param>
public readonly record struct FileRepair(byte[]? Content, string Virus, string Problem);

/// <summary>
/// The answer about one boot block.
/// </summary>
/// <param name="IsVirus">
/// <see langword="true"/> when the block is a known virus.
/// </param>
/// <param name="Name">
/// The name of the virus, or a description of the block.
/// </param>
public readonly record struct BootCheck(bool IsVirus, string Name);

/// <summary>
/// Something that knows Amiga viruses by looking at a file or a boot block.
/// </summary>
/// <remarks>
/// <see cref="XvsLibrary"/> is the real one. The interface lets the tests check how disks are walked
/// without the library, which is not part of this repository.
/// </remarks>
public interface IVirusLibrary
{
    /// <summary>
    /// Name and version, for example <c>xvs 33.49 (11.04.2025)</c>.
    /// </summary>
    string Version { get; }

    /// <summary>
    /// The largest file that can be checked, in bytes.
    /// </summary>
    int LargestFile { get; }

    /// <summary>
    /// Checks the content of a file.
    /// </summary>
    /// <param name="content">
    /// Every byte of the file. It is not changed.
    /// </param>
    /// <returns>
    /// The answer.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The library could not finish on this file.
    /// </exception>
    FileCheck CheckFile(ReadOnlySpan<byte> content);

    /// <summary>
    /// Takes a virus that attached itself to a program (<see cref="AmigaFileKind.LinkVirus"/>) out of it.
    /// </summary>
    /// <param name="content">
    /// Every byte of the infected file. It is not changed.
    /// </param>
    /// <returns>
    /// The program without that virus, or why it could not be done. There can be another virus under the first,
    /// so the result must be checked again.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The library could not finish on this file.
    /// </exception>
    FileRepair RepairFile(ReadOnlySpan<byte> content);

    /// <summary>
    /// Checks a boot block.
    /// </summary>
    /// <param name="block">
    /// The 1024 bytes. They are not changed.
    /// </param>
    /// <returns>
    /// The answer.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The library could not finish on this block.
    /// </exception>
    BootCheck CheckBootBlock(ReadOnlySpan<byte> block);
}

/// <summary>
/// Thrown when the Amiga virus library is missing, is not the tested version, or stops with an error.
/// </summary>
public sealed class VirusLibraryException : Exception
{
    /// <summary>
    /// Creates the exception.
    /// </summary>
    /// <param name="message">
    /// What is wrong, in words for the user.
    /// </param>
    /// <param name="inner">
    /// The error behind it, or <see langword="null"/>.
    /// </param>
    public VirusLibraryException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}
