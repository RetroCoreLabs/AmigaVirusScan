//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using RetroIO.Storage.Formats.Drivers;

namespace AmigaVirusScan.Core;

/// <summary>
/// Fetches, keeps and opens the authors' package of xvs.library.
/// </summary>
/// <remarks>
/// The authors allow copies of the complete, unchanged package only. So this program holds no copy: it
/// downloads the package from Aminet when the user says yes, and keeps it as it came, one .lha file.
/// The library is taken out of it in memory at every start. The file must have the SHA-256 of the
/// version this program was tested with; another version is refused until it is tested.
/// </remarks>
public static class XvsPackage
{
    /// <summary>
    /// Where the package comes from.
    /// </summary>
    public const string Address = "https://aminet.net/util/virus/xvslibrary.lha";

    /// <summary>
    /// The page about the package, for people.
    /// </summary>
    public const string Page = "https://aminet.net/package/util/virus/xvslibrary";

    /// <summary>
    /// The version this program was tested with.
    /// </summary>
    public const string TestedVersion = "33.49";

    /// <summary>
    /// The size of that version's package in bytes.
    /// </summary>
    public const int Size = 103_129;

    /// <summary>
    /// The SHA-256 of that version's package.
    /// </summary>
    public const string Sha256 = "7642b238e8df256e3519a909682f43b607e61df383e04766b660b773713b2c0a";

    /// <summary>
    /// The name of the package file.
    /// </summary>
    public const string FileName = "xvslibrary.lha";

    private const string LibraryInPackage = "/xvs/libs/xvs.library";

    /// <summary>
    /// Gives the folder the package is kept in.
    /// </summary>
    /// <param name="home">
    /// The program's data folder.
    /// </param>
    /// <returns>
    /// The folder. It need not exist.
    /// </returns>
    public static string FolderIn(string home) => Path.Combine(home, "VirusLibrary");

    /// <summary>
    /// Tells whether the package is in a folder. Its content is checked when it is opened.
    /// </summary>
    /// <param name="folder">
    /// The folder the program keeps it in.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when the file is there.
    /// </returns>
    public static bool IsIn(string folder) => File.Exists(Path.Combine(folder, FileName));

    /// <summary>
    /// Downloads the package, checks it and puts it in a folder.
    /// </summary>
    /// <param name="folder">
    /// The folder to put it in; it is made when it is not there.
    /// </param>
    /// <param name="client">
    /// What does the download; <see langword="null"/> for a normal one.
    /// </param>
    /// <param name="cancel">
    /// Stops the download.
    /// </param>
    /// <returns>
    /// The path of the package file.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The download failed, or what came is not the tested version.
    /// </exception>
    /// <exception cref="IOException">
    /// The file could not be written.
    /// </exception>
    public static async Task<string> DownloadAsync(string folder, HttpClient? client = null, CancellationToken cancel = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);

        byte[] package;
        HttpClient http = client ?? new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        try
        {
            // A little more than expected is let in, so a new version gets the right message below. An
            // endless answer is cut off.
            using HttpRequestMessage request = new(HttpMethod.Get, Address);
            using HttpResponseMessage answer = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel).ConfigureAwait(false);
            answer.EnsureSuccessStatusCode();
            await answer.Content.LoadIntoBufferAsync(Size * 10L, cancel).ConfigureAwait(false);
            package = await answer.Content.ReadAsByteArrayAsync(cancel).ConfigureAwait(false);
        }
        catch (Exception error) when (error is HttpRequestException || (error is TaskCanceledException && !cancel.IsCancellationRequested))
        {
            throw new VirusLibraryException("The virus library could not be downloaded from aminet.net: " + error.Message, error);
        }
        finally
        {
            if (client is null)
            {
                http.Dispose();
            }
        }

        Check(package, "What aminet.net gave");

        // Written under another name first, so a stop half way never leaves half a package.
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, FileName);
        string unfinished = path + ".part";
        await File.WriteAllBytesAsync(unfinished, package, cancel).ConfigureAwait(false);
        File.Move(unfinished, path, overwrite: true);
        return path;
    }

    /// <summary>
    /// Opens the package in a folder and starts the library in it.
    /// </summary>
    /// <param name="folder">
    /// The folder the program keeps it in.
    /// </param>
    /// <returns>
    /// The running library.
    /// </returns>
    /// <exception cref="VirusLibraryException">
    /// The package is not there, is not the tested version, or the library does not start.
    /// </exception>
    /// <exception cref="IOException">
    /// The package could not be read.
    /// </exception>
    public static XvsLibrary Open(string folder)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        string path = Path.Combine(folder, FileName);
        if (!File.Exists(path))
        {
            throw new VirusLibraryException("The Amiga virus library is not downloaded yet.");
        }

        byte[] package = FileOpener.ReadAllBytes(path);
        Check(package, path);

        using LhaDriver archive = new();
        archive.Mount(new MemoryStream(package, writable: false), readOnly: true);
        return new XvsLibrary(archive.ReadFile(LibraryInPackage));
    }

    /// <summary>
    /// Stops when bytes are not the tested package.
    /// </summary>
    /// <param name="package">
    /// The bytes.
    /// </param>
    /// <param name="what">
    /// What they are, for the message.
    /// </param>
    /// <exception cref="VirusLibraryException">
    /// They are something else.
    /// </exception>
    internal static void Check(byte[] package, string what)
    {
        string found = Convert.ToHexStringLower(SHA256.HashData(package));
        if (found != Sha256)
        {
            throw new VirusLibraryException(what + " is not the package of xvs.library " + TestedVersion
                + " that this program was tested with. It is a newer version or damaged, and is not used. SHA-256: " + found);
        }
    }
}
