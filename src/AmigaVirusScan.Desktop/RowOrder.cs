//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using System;
using System.Collections;
using System.Collections.Generic;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The order of two lines of a list, for a column whose text does not sort right by itself: numbers, and lists with
/// folders in them.
/// </summary>
/// <typeparam name="T">
/// The kind of line.
/// </typeparam>
internal sealed class RowOrder<T> : IComparer, IComparer<T>
    where T : class
{
    private readonly Comparison<T> _order;

    /// <summary>
    /// Initializes a new instance of the <see cref="RowOrder{T}"/> class.
    /// </summary>
    /// <param name="order">
    /// Tells which of two lines comes first.
    /// </param>
    public RowOrder(Comparison<T> order)
    {
        _order = order;
    }

    /// <inheritdoc/>
    public int Compare(object? x, object? y) => Compare(x as T, y as T);

    /// <inheritdoc/>
    public int Compare(T? x, T? y) => x == null || y == null ? (x == null ? 0 : 1) - (y == null ? 0 : 1) : _order(x, y);
}
