//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Reflection;

namespace AmigaVirusScan.Core;

/// <summary>
/// The version number and build time of the program, read from the assembly the build stamped.
/// </summary>
/// <remarks>
/// The build (<c>Directory.Build.props</c>) writes the version and the date and time of the build
/// into every assembly. The window program shows them in its bottom row and on its
/// About page.
/// </remarks>
public static class BuildIdentity
{
    /// <summary>
    /// Gets the version number without the "+commit" tail the SDK may add, for example <c>0.1.0</c>.
    /// </summary>
    public static string Version { get; } = ReadVersion(typeof(BuildIdentity).Assembly);

    /// <summary>
    /// Gets the build date and time as the build wrote them, or an empty string for an assembly without a stamp.
    /// </summary>
    public static string Built { get; } = ReadBuilt(typeof(BuildIdentity).Assembly);

    /// <summary>
    /// Reads the version number of an assembly.
    /// </summary>
    /// <param name="assembly">
    /// The assembly to read.
    /// </param>
    /// <returns>
    /// The version without any "+commit" tail, or <c>unknown</c>.
    /// </returns>
    public static string ReadVersion(Assembly assembly)
    {
        ArgumentNullException.ThrowIfNull(assembly);
        string version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? assembly.GetName().Version?.ToString()
            ?? "unknown";

        int plus = version.IndexOf('+', StringComparison.Ordinal);
        return plus >= 0 ? version.Substring(0, plus) : version;
    }

    /// <summary>
    /// Reads the build date and time of an assembly.
    /// </summary>
    /// <param name="assembly">
    /// The assembly to read.
    /// </param>
    /// <returns>
    /// Date and time separated by a space, the date alone, or an empty string when the build wrote none.
    /// </returns>
    public static string ReadBuilt(Assembly assembly)
    {
        ArgumentNullException.ThrowIfNull(assembly);
        object[] metadata = assembly.GetCustomAttributes(typeof(AssemblyMetadataAttribute), inherit: false);
        string? date = null;
        string? time = null;
        for (int i = 0; i < metadata.Length; i++)
        {
            AssemblyMetadataAttribute item = (AssemblyMetadataAttribute)metadata[i];
            if (item.Key == "BuildDate")
            {
                date = item.Value;
            }
            else if (item.Key == "BuildTime")
            {
                time = item.Value;
            }
        }

        if (string.IsNullOrEmpty(date))
        {
            return string.Empty;
        }

        return string.IsNullOrEmpty(time) ? date : date + " " + time;
    }
}
