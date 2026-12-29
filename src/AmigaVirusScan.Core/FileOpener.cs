//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.Threading;

namespace AmigaVirusScan.Core;

/// <summary>
/// Opens files, and waits a moment when Windows says another program is holding the file.
/// </summary>
/// <remarks>
/// On Windows a file that was just written (a backup this tool made a moment ago, an image that
/// was just copied or downloaded) is often held for a short time by the virus scanner or the
/// search indexer. An open in that moment fails with "The process cannot access the file because
/// it is being used by another process" - a sharing violation (Win32 error 32) or a lock violation
/// (error 33). That is not a real failure, so the open is tried again every 20 ms for up to two
/// seconds. If the file is still held after that, the ORIGINAL error is passed on unchanged: it is
/// never swallowed and nothing is returned in its place.
/// </remarks>
public static class FileOpener
{
    /// <summary>
    /// Win32 ERROR_SHARING_VIOLATION: another handle is open without the needed sharing.
    /// </summary>
    private const int ErrorSharingViolation = 32;

    /// <summary>
    /// Win32 ERROR_LOCK_VIOLATION: another process has locked part of the file.
    /// </summary>
    private const int ErrorLockViolation = 33;

    /// <summary>
    /// EWOULDBLOCK on Linux: another program holds the file, and the open does not wait for it.
    /// </summary>
    private const int WouldBlockOnLinux = 11;

    /// <summary>
    /// EWOULDBLOCK on a Mac, which has another number for it.
    /// </summary>
    private const int WouldBlockOnMac = 35;

    /// <summary>
    /// How long to wait between two tries.
    /// </summary>
    private static readonly TimeSpan s_retryPause = TimeSpan.FromMilliseconds(20);

    /// <summary>
    /// How long to keep trying before giving up.
    /// </summary>
    private static readonly TimeSpan s_retryLimit = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Opens a file, retrying for up to two seconds while another program holds it.
    /// </summary>
    /// <param name="path">
    /// The file to open.
    /// </param>
    /// <param name="mode">
    /// How to open or create it.
    /// </param>
    /// <param name="access">
    /// Read, write or both.
    /// </param>
    /// <param name="share">
    /// What other programs may do with the file meanwhile.
    /// </param>
    /// <returns>
    /// The open stream.
    /// </returns>
    /// <exception cref="IOException">
    /// The file could not be opened; for a held file, the error of the last try.
    /// </exception>
    public static FileStream Open(string path, FileMode mode, FileAccess access, FileShare share)
    {
        long startedAt = Environment.TickCount64;
        while (true)
        {
            try
            {
                return new FileStream(path, mode, access, share);
            }
            catch (IOException error) when (IsHeldByAnotherProgram(error)
                && Environment.TickCount64 - startedAt < (long)s_retryLimit.TotalMilliseconds)
            {
                Thread.Sleep(s_retryPause);
            }
        }
    }

    /// <summary>
    /// Reads a whole file into memory, with the same retry as <see cref="Open"/>.
    /// </summary>
    /// <param name="path">
    /// The file to read.
    /// </param>
    /// <returns>
    /// Every byte of the file.
    /// </returns>
    public static byte[] ReadAllBytes(string path)
    {
        using FileStream stream = Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] data = new byte[stream.Length];
        stream.ReadExactly(data);
        return data;
    }

    /// <summary>
    /// Gives a file another name, and waits a moment when another program holds it, as <see cref="Open"/> does.
    /// </summary>
    /// <param name="from">
    /// The file.
    /// </param>
    /// <param name="to">
    /// Its new name.
    /// </param>
    /// <param name="replace">
    /// True to replace a file that has the new name already; with false that is an error.
    /// </param>
    public static void Move(string from, string to, bool replace)
    {
        long startedAt = Environment.TickCount64;
        while (true)
        {
            try
            {
                File.Move(from, to, replace);
                return;
            }
            catch (Exception error) when ((error is IOException held && IsHeldByAnotherProgram(held) || IsTargetHeld(error, to, replace))
                && Environment.TickCount64 - startedAt < (long)s_retryLimit.TotalMilliseconds)
            {
                Thread.Sleep(s_retryPause);
            }
        }
    }

    // When the file to be replaced is held by another program, Windows answers "access denied" instead of "in use". It
    // says the same for a file that is write-protected; waiting does not help there.
    private static bool IsTargetHeld(Exception error, string to, bool replace)
        => replace && error is UnauthorizedAccessException && File.Exists(to) && (File.GetAttributes(to) & FileAttributes.ReadOnly) == 0;

    // Tells whether an error is the "used by another process" kind that passes by itself.
    private static bool IsHeldByAnotherProgram(IOException error)
    {
        // On Linux and the Mac .NET gives the system's own error number.
        if (!OperatingSystem.IsWindows())
        {
            return error.HResult == (OperatingSystem.IsMacOS() ? WouldBlockOnMac : WouldBlockOnLinux);
        }

        // The Win32 error number is the low 16 bits of HResult.
        int code = error.HResult & 0xFFFF;
        return code == ErrorSharingViolation || code == ErrorLockViolation;
    }
}
