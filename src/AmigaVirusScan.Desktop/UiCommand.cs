//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Windows.Input;

namespace AmigaVirusScan.Desktop;

/// <summary>
/// A named action of the window that a button, a menu item, a key and the MCP server all run.
/// </summary>
/// <remarks>
/// The name follows the house pattern <c>ui.thing.verb</c>. Because every action is one of these,
/// nothing in the window can be done only with the mouse: whatever a person can click, a script
/// can call by name through the MCP server, and it runs the very same code.
/// A menu item or button gives the first argument in its CommandParameter.
/// </remarks>
internal sealed class UiCommand : ICommand
{
    private readonly Run? _run;
    private readonly RunWithArguments? _runWith;

    /// <summary>
    /// Initializes a new instance of the <see cref="UiCommand"/> class for an action without arguments.
    /// </summary>
    /// <param name="name">
    /// The command's name, for example <c>ui.settings.open</c>.
    /// </param>
    /// <param name="description">
    /// What it does, for an MCP client.
    /// </param>
    /// <param name="run">
    /// What the command does.
    /// </param>
    public UiCommand(string name, string description, Run run)
    {
        Name = name;
        Description = description;
        _run = run;
        Arguments = Array.Empty<string>();
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="UiCommand"/> class for an action with arguments.
    /// </summary>
    /// <param name="name">
    /// The command's name, for example <c>ui.scan.add</c>.
    /// </param>
    /// <param name="description">
    /// What it does and what its arguments are, for an MCP client.
    /// </param>
    /// <param name="arguments">
    /// The arguments' names, in order. A name that ends in a question mark may be left out.
    /// </param>
    /// <param name="run">
    /// What the command does.
    /// </param>
    public UiCommand(string name, string description, string[] arguments, RunWithArguments run)
    {
        Name = name;
        Description = description;
        _runWith = run;
        Arguments = arguments;
    }

    /// <summary>
    /// What a command without arguments does when it runs.
    /// </summary>
    public delegate void Run();

    /// <summary>
    /// What a command with arguments does when it runs.
    /// </summary>
    /// <param name="values">
    /// One value for each argument; null for one that was left out.
    /// </param>
    /// <returns>
    /// The answer, or null when there is nothing to say.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Thrown, with a message fit to show, when a value is wrong.
    /// </exception>
    public delegate string? RunWithArguments(string?[] values);

    /// <summary>
    /// Says why a command cannot run now.
    /// </summary>
    /// <returns>
    /// The reason, or null when it can.
    /// </returns>
    public delegate string? WhyNot();

    /// <inheritdoc/>
    public event EventHandler? CanExecuteChanged
    {
        add { }
        remove { }
    }

    /// <summary>
    /// Gets or sets what says why the command cannot run now; null when it always can.
    /// </summary>
    public WhyNot? Refused { get; set; }

    /// <summary>
    /// Gets the command's name.
    /// </summary>
    public string Name { get; }

    /// <summary>
    /// Gets what the command does.
    /// </summary>
    public string Description { get; }

    /// <summary>
    /// Gets the arguments' names, in order; a name that ends in a question mark may be left out.
    /// </summary>
    public string[] Arguments { get; }

    /// <inheritdoc/>
    public bool CanExecute(object? parameter) => true;

    /// <inheritdoc/>
    public void Execute(object? parameter)
    {
        if (Refused?.Invoke() != null)
        {
            return;
        }

        string?[] values = new string?[Arguments.Length];
        if (values.Length > 0)
        {
            values[0] = parameter as string;
        }

        Invoke(values);
    }

    /// <summary>
    /// Runs the command.
    /// </summary>
    /// <param name="values">
    /// One value for each of <see cref="Arguments"/>.
    /// </param>
    /// <returns>
    /// The answer, or null when there is nothing to say.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Thrown when the command cannot run now or a value is wrong.
    /// </exception>
    public string? Invoke(string?[] values)
    {
        string? whyNot = Refused?.Invoke();
        if (whyNot != null)
        {
            throw new ArgumentException(whyNot);
        }

        if (_runWith != null)
        {
            return _runWith(values);
        }

        _run!();
        return null;
    }
}
