//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Data.Converters;

namespace AmigaVirusScan.Desktop
{
    /// <summary>
    /// Picks the panel that lays out the lines below one line of the Directory tree.
    /// </summary>
    /// <remarks>
    /// A folder can hold a thousand disks, so a long list builds only the lines on screen. Such a panel guesses the height
    /// of the lines it did not build. With one inside another the guesses are so far off that the tree cannot
    /// be scrolled to a line. Short lists therefore build all their lines, and their height is exact.
    /// </remarks>
    public static class LinesPanel
    {
        private const int LongList = 100;

        private static readonly FuncTemplate<Panel?> s_all = new FuncTemplate<Panel?>(() => new StackPanel());
        private static readonly FuncTemplate<Panel?> s_onScreen = new FuncTemplate<Panel?>(() => new VirtualizingStackPanel());

        /// <summary>
        /// Gives the panel for the lines below a <see cref="DirectoryNode"/>.
        /// </summary>
        public static readonly IValueConverter For = new FuncValueConverter<DirectoryNode?, ITemplate<Panel?>>(
            node => node != null && node.Children.Count > LongList ? s_onScreen : s_all);
    }
}
