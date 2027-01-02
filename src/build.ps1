<#
.SYNOPSIS
  Builds and tests everything, then makes each program as ONE file with everything embedded.

.DESCRIPTION
  This is THE build. A PC, the build on every push and the release made from a tag (both through
  .github/workflows/programs.yml) all run this one script, so they cannot differ. It runs on Windows,
  Linux and the Mac, and makes the programs for the system it runs on.

  Result, in src\publish:

    AmigaVirusScan.Desktop.exe   the window program
    amigavirusscan.exe           the command-line program

  On Linux and the Mac the names are the same without .exe. Each file holds the .NET runtime, every library and the boot block database. Nothing has to be
  installed and nothing may lie beside it. The switches that do this are in the two project files
  and in Directory.Build.props, so a plain "dotnet publish -r win-x64" gives the same file.

  The script stops with an error when a program comes out as anything but exactly one file.

  "dotnet build" alone still makes the usual bin folders with loose .dll files. The tests run from
  those; they are not the programs to use or hand out.

.PARAMETER Version
  The version written into the programs, for example 1.2.3 or 1.2.3-rc.1. The release passes the
  tag without its leading v. Default: the VersionPrefix in Directory.Build.props.

.PARAMETER Runtime
  What to make the programs for: win-x64, linux-x64, osx-x64 (Mac with Intel) or osx-arm64 (Mac with
  Apple silicon). Default: the system and processor this runs on.

.PARAMETER Output
  Where the finished programs go. Default: the folder publish beside this script.

.PARAMETER SkipTests
  Do not run the tests first. The default is to run them and stop when one fails.

.EXAMPLE
  .\build.ps1
  .\build.ps1 -SkipTests
  .\build.ps1 -Version 1.2.3
#>
param(
    [string]$Version = '',
    [string]$Runtime = '',
    [string]$Output = '',
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$processor = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$here = $(if ($IsLinux) { 'linux-' } elseif ($IsMacOS) { 'osx-' } else { 'win-' }) + $processor
if (-not $Runtime) { $Runtime = $here }
if ($Runtime -notin 'win-x64', 'linux-x64', 'osx-x64', 'osx-arm64') { throw "there is no program for $Runtime" }
$end = if ($Runtime -like 'win-*') { '.exe' } else { '' }
if (-not $Output) { $Output = Join-Path $root 'publish' }
# A relative folder is meant from where the caller stands, not from the script's own folder.
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)

$programs = @(
    @{ Project = 'AmigaVirusScan.Desktop'; Exe = "AmigaVirusScan.Desktop$end" },
    @{ Project = 'AmigaVirusScan.Cli';     Exe = "amigavirusscan$end" }
)

# A program that is running cannot be replaced. Say so now, not after minutes of building. Nothing is
# closed here: the window may hold somebody's list of disks.
foreach ($p in $programs) {
    $target = Join-Path $Output $p.Exe
    if (-not (Test-Path $target)) { continue }
    # Windows and the virus scanner can hold the file a moment longer than the program ran: try for 5 seconds.
    for ($try = 1; ; $try++) {
        try { [IO.File]::Open($target, 'Open', 'ReadWrite', 'None').Dispose(); break }
        catch {
            if ($try -lt 50) { Start-Sleep -Milliseconds 100; continue }
            throw "$target cannot be replaced. Close the program if it is running, or use -Output for another folder. ($($_.Exception.InnerException.Message))"
        }
    }
}

# nodeReuse:false on every call: without it build processes stay behind and hold the .dll files
# open, and the next build then silently keeps the old ones.
Push-Location $root
try {
    # ------------------------------------------------------------ build and test
    dotnet build -c Release -nodeReuse:false
    if ($LASTEXITCODE -ne 0) { throw 'the build failed' }

    if (-not $SkipTests) {
        dotnet test -c Release --no-build -nodeReuse:false
        if ($LASTEXITCODE -ne 0) { throw 'a test failed; no program was made' }
    }

    # ------------------------------------------------------------ one file for each program
    New-Item -ItemType Directory -Force $Output | Out-Null
    foreach ($p in $programs) {
        # A folder of its own for each program, emptied first, so that every file found in it was
        # made by this publish and a loose file cannot hide among older ones.
        $stage = Join-Path $root "$($p.Project)/bin/Release/publish-$Runtime"
        if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }

        $publishArgs = @($p.Project, '-c', 'Release', '-r', $Runtime, '-o', $stage, '-nodeReuse:false')
        if ($Version) { $publishArgs += "-p:Version=$Version" }
        dotnet publish @publishArgs
        if ($LASTEXITCODE -ne 0) { throw "the publish of $($p.Project) failed" }

        $files = @(Get-ChildItem $stage -Recurse -File)
        if ($files.Count -ne 1 -or $files[0].Name -ne $p.Exe) {
            throw "$($p.Project) must come out as the one file $($p.Exe), but the publish made: $($files.Name -join ', ')"
        }
        # Only a Windows program carries its version where it can be read from outside. For the others the
        # command-line program is asked below, and eng/check-download.ps1 asks the window program.
        if ($Version -and $Runtime -eq 'win-x64' -and $here -like 'win-*') {
            $stamped = $files[0].VersionInfo.ProductVersion
            if (($stamped -split '\+')[0] -ne $Version) { throw "$($p.Exe) says version $stamped, not $Version" }
        }
        # Windows keeps the spelling of a file that is there already (AmigaVirusScan.exe was the window program once).
        $target = Join-Path $Output $p.Exe
        if (Test-Path $target) { Remove-Item -LiteralPath $target }
        Copy-Item $files[0].FullName $target
        Remove-Item $stage -Recurse -Force
    }

    # The command-line program can prove that it starts; the window program would open a window.
    if ($Runtime -eq $here) {
        $said = & (Join-Path $Output "amigavirusscan$end") version
        $said
        if ($LASTEXITCODE -ne 0) { throw 'the command-line program does not start' }
        if ($Version -and "$said" -notlike "*amigavirusscan $Version*") { throw "the command-line program does not say version $Version" }
    }

    ''
    'One file each:'
    foreach ($p in $programs) {
        $file = Get-Item (Join-Path $Output $p.Exe)
        '  {0,-24} {1,6:N1} MB  {2}' -f $file.Name, ($file.Length / 1MB), $file.FullName
    }
}
finally { Pop-Location }
