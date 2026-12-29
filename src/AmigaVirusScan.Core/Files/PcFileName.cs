//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;

namespace AmigaVirusScan.Core;

/// <summary>
/// Gives an Amiga file name a form that Windows takes.
/// </summary>
/// <remarks>
/// An Amiga name can hold almost any character. It comes from the disk image, so it is not trusted: a file called
/// <c>..</c> or <c>a\b</c> must not end up outside the folder that was chosen.
/// </remarks>
public static class PcFileName
{
    private const string Forbidden = "<>:\"/\\|?*";

    // Names Windows keeps for devices, with or without something after a dot.
    private static readonly string[] s_devices = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

    /// <summary>
    /// Gives the name to use on the PC.
    /// </summary>
    /// <param name="amigaName">
    /// The name on the Amiga disk, without a folder.
    /// </param>
    /// <returns>
    /// The same name when Windows takes it; otherwise the name with a <c>_</c> for each character it does not take.
    /// </returns>
    public static string From(string amigaName)
    {
        ArgumentNullException.ThrowIfNull(amigaName);
        if (amigaName.Length == 0)
        {
            return "_";
        }

        char[] name = amigaName.ToCharArray();
        for (int i = 0; i < name.Length; i++)
        {
            if (char.IsControl(name[i]) || Forbidden.Contains(name[i], StringComparison.Ordinal))
            {
                name[i] = '_';
            }
        }

        // Windows drops dots and spaces at the end without a word, so "Work." and "Work" would be one file.
        for (int i = name.Length - 1; i >= 0 && name[i] is '.' or ' '; i--)
        {
            name[i] = '_';
        }

        string result = new(name);
        int dot = result.IndexOf('.', StringComparison.Ordinal);
        string stem = dot < 0 ? result : result.Substring(0, dot);
        return IsDevice(stem.TrimEnd(' ')) ? stem + "_" + result.Substring(stem.Length) : result;
    }

    private static bool IsDevice(string stem)
    {
        for (int i = 0; i < s_devices.Length; i++)
        {
            if (string.Equals(stem, s_devices[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // COM1 to COM9 and LPT1 to LPT9; the small raised 1, 2 and 3 count as digits there.
        return stem.Length == 4
            && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase))
            && (char.IsAsciiDigit(stem[3]) || stem[3] is '\u00B9' or '\u00B2' or '\u00B3');
    }
}
