# Contributing to AmigaVirusScan

Thanks for looking. This file says how to get a build running, what the code is expected to look
like, and what will get a change sent back.

## Getting a build

| # | Requirement | How to check |
|---|---|---|
| 1 | The .NET SDK named in `src/global.json` | `dotnet --version` |
| 2 | The packages of RetroFrame, RetroIO and RetroCore | see the next section |
| 3 | For the documentation checks: Python 3 | `python --version` |

```powershell
cd src
.\build.ps1
```

It builds, runs the tests and makes each program as one file with everything embedded, in
`src/publish`. It works on Windows, and on Linux and the Mac with PowerShell 7. GitHub runs the same script on all
three, on every push and for every release (`.github/workflows/programs.yml`). While you work on
the code, `dotnet build` and `dotnet test` do as usual.

### Packages from three other repositories

| Repository | What is used |
|---|---|
| [RetroFrame](https://github.com/RetroCoreLabs/RetroFrame) | the frame, themes and dialogs of the window; the data folder |
| [RetroIO](https://github.com/RetroCoreLabs/RetroIO) | reading Amiga floppies, hard disks, LhA and LZX archives |
| [RetroCore](https://github.com/RetroCoreLabs/RetroCore) | the emulated 68020 processor that runs the Amiga virus library |

They come as NuGet packages of version `0.1.0-local.*`, which are not on nuget.org. Make them once,
in a folder of your choice:

```powershell
# in a folder that holds the AmigaVirusScan clone
git clone https://github.com/RetroCoreLabs/RetroFrame.git
git clone https://github.com/RetroCoreLabs/RetroIO.git
git clone https://github.com/RetroCoreLabs/RetroCore.git
AmigaVirusScan/src/eng/pack-siblings.ps1 -From . -Output feed
dotnet nuget update source local --source "$PWD/feed" --configfile AmigaVirusScan/src/nuget.config
```

The last line changes `src/nuget.config` in your clone. Leave that change out of your commits.

> [!IMPORTANT]
> Pass **`-nodeReuse:false`** on every `dotnet build` and `dotnet test`. Without it, build processes
> stay behind and can hold a lock on the output; the next build then keeps the old file and the
> tests pass against old code.

## What the code is expected to look like

 - **No LINQ, and avoid `foreach`.** Use index-based `for` loops.
 - **Unit tests only**, in the existing test projects (NUnit, its own asserts). Never add a separate
   program that prints something and exits - it cannot fail a build.
 - **Keep the comments, and add more.** A comment that gives a source, an offset or the reason a
   thing is not done the obvious way is the most valuable line in the file.
 - **Plain words**, in code, comments, commit messages and documentation.
 - Every public member has an XML comment; the build fails without it.
 - Run `dotnet format` if the layout drifts.

**Every menu item and button of the window is a named command** (`MainWindow.Commands.cs`). The
control server offers the same commands as tools, so a new action is reachable both ways.

### Never add a live virus

No infected disk image and no virus boot block goes into the repository, not even as a test file.
Tests build their boot blocks from a few hand-written instructions (`TestBlocks.cs`). The tests over
real boot blocks read a folder outside the repository, named by `AMIGAVIRUSSCAN_TEST_DATA`.

The Amiga virus library does not go in either: it may only be passed on as its authors allow. The
tests that run it read the folder named by `AMIGAVIRUSSCAN_VIRUS_LIBRARY`.

### The database files

The three XML files in `src/AmigaVirusScan.Core/Database` are kept byte for byte as their authors
published them. Do not edit them; see the README in that folder for how to move to a newer version.

## Documentation

```powershell
python src/eng/check-docs.py            # links, headings, machine-specific paths
python src/eng/gen_docs_site.py --check # every document has a place on the site
pwsh src/eng/check-paths.ps1            # machine-specific paths in every other file
```

All three must exit 0; the build on GitHub runs them too. A new `.md` file needs a line in the
`NAV` list of `src/eng/gen_docs_site.py`.

To see the documentation site as it will look, from the repository root:

```powershell
pip install -r src/docs-site/requirements.txt
python src/eng/gen_docs_site.py
mkdocs serve -f src/docs-site/build-site/mkdocs.yml
```

The pictures of the window are made by a script, on Windows: `python src/eng/make-pictures.py`. Run
it after a change that shows, and look at the result before you commit it.

## Submitting a change

 1. Branch off `main`. Do not commit to `main` directly.
 2. One logical change per commit. The message says **what changed and why**, in plain words. If you
    measured something, put the number in the message.
 3. Build and tests pass before you open the pull request.
 4. Say in the pull request what you verified and how. A change to the detection rule needs numbers:
    how many of the sample viruses it finds, and how many harmless boot blocks it flags.
 5. If something is still broken or unfinished, say so plainly.

## Licence

By contributing you agree your work is licensed under the MIT licence in [LICENSE](../LICENSE).
