//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections.Generic;

namespace AmigaVirusScan.Core;

/// <summary>
/// Hands out and takes back pieces of the emulated Amiga's memory, as AllocMem and FreeMem do.
/// </summary>
/// <remarks>
/// The free pieces are kept in address order. The first one that is large enough is used, and a piece
/// that comes back is joined with its free neighbours, so checking many thousands of files does not
/// use the memory up.
/// </remarks>
internal sealed class AmigaHeap
{
    // Exec hands out memory in pieces of 8 bytes (MEM_BLOCKSIZE in exec/memory.h).
    private const uint Granule = 8;

    private readonly List<Piece> _free = [];
    private readonly Dictionary<uint, uint> _used = [];

    /// <summary>
    /// Creates the heap over a range of addresses.
    /// </summary>
    /// <param name="start">
    /// The first address.
    /// </param>
    /// <param name="end">
    /// The address after the last one.
    /// </param>
    public AmigaHeap(uint start, uint end)
    {
        _free.Add(new Piece(start, end - start));
    }

    /// <summary>
    /// Bytes in use now.
    /// </summary>
    public uint Used { get; private set; }

    /// <summary>
    /// Takes a piece.
    /// </summary>
    /// <param name="size">
    /// Its size in bytes.
    /// </param>
    /// <returns>
    /// The address, or 0 when there is no piece that large, as AllocMem answers.
    /// </returns>
    public uint Allocate(uint size)
    {
        if (size == 0 || size > int.MaxValue)
        {
            return 0;
        }

        uint rounded = (size + Granule - 1) & ~(Granule - 1);
        for (int i = 0; i < _free.Count; i++)
        {
            Piece piece = _free[i];
            if (piece.Size < rounded)
            {
                continue;
            }

            if (piece.Size == rounded)
            {
                _free.RemoveAt(i);
            }
            else
            {
                _free[i] = new Piece(piece.Start + rounded, piece.Size - rounded);
            }

            _used.Add(piece.Start, rounded);
            Used += rounded;
            return piece.Start;
        }

        return 0;
    }

    /// <summary>
    /// Gives a piece back.
    /// </summary>
    /// <param name="address">
    /// The address <see cref="Allocate"/> gave.
    /// </param>
    /// <returns>
    /// <see langword="false"/> when no piece in use starts there.
    /// </returns>
    public bool Release(uint address)
    {
        if (!_used.Remove(address, out uint size))
        {
            return false;
        }

        Used -= size;
        int at = 0;
        while (at < _free.Count && _free[at].Start < address)
        {
            at++;
        }

        // Join with the free piece after it, then with the one before it.
        if (at < _free.Count && address + size == _free[at].Start)
        {
            size += _free[at].Size;
            _free.RemoveAt(at);
        }

        if (at > 0 && _free[at - 1].Start + _free[at - 1].Size == address)
        {
            _free[at - 1] = new Piece(_free[at - 1].Start, _free[at - 1].Size + size);
        }
        else
        {
            _free.Insert(at, new Piece(address, size));
        }

        return true;
    }

    private readonly record struct Piece(uint Start, uint Size);
}
