//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds viruses in Amiga floppy and hard disk images
//

using Avalonia.Controls;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// The Log tab: the text of the log of changes.
/// </summary>
public partial class LogPage : UserControl
{
    /// <summary>
    /// Initializes a new instance of the <see cref="LogPage"/> class.
    /// </summary>
    public LogPage()
    {
        InitializeComponent();
    }

    /// <summary>
    /// Shows the log.
    /// </summary>
    /// <param name="text">
    /// The entries.
    /// </param>
    /// <param name="path">
    /// Where the file is.
    /// </param>
    internal void Show(string text, string path)
    {
        LogBox.Text = text;
        FileText.Text = path;
    }
}
