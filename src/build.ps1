<#
.SYNOPSIS
  Builds and tests everything, then makes each program as ONE .exe with everything embedded.

.DESCRIPTION
  This is THE build. A PC, the build on every push (.github/workflows/build.yml) and the release
  made from a tag (.github/workflows/release.yml) all run this one script, so they cannot differ.

  Result, in src\publish:

    AmigaVirusScan.exe       the window program
    amigavirusscan-cli.exe   the command-line program

  Each .exe holds the .NET runtime, every library and the boot block database. Nothing has to be
  installed and nothing may lie beside it. The switches that do this are in the two project files
  and in Directory.Build.props, so a plain "dotnet publish -r win-x64" gives the same file.

  The script stops with an error when a program comes out as anything but exactly one .exe.

  "dotnet build" alone still makes the usual bin folders with loose .dll files. The tests run from
  those; they are not the programs to use or hand out.

.PARAMETER Version
  The version written into the programs, for example 1.2.3 or 1.2.3-rc.1. The release passes the
  tag without its leading v. Default: the VersionPrefix in Directory.Build.props.

.PARAMETER Output
  Where the finished .exe files go. Default: the folder publish beside this script.

.PARAMETER SkipTests
  Do not run the tests first. The default is to run them and stop when one fails.

.EXAMPLE
  .\build.ps1
  .\build.ps1 -SkipTests
  .\build.ps1 -Version 1.2.3
#>
param(
    [string]$Version = '',
    [string]$Output = '',
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$runtime = 'win-x64'
if (-not $Output) { $Output = Join-Path $root 'publish' }
# A relative folder is meant from where the caller stands, not from the script's own folder.
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)

$programs = @(
    @{ Project = 'AmigaVirusScan.Desktop'; Exe = 'AmigaVirusScan.exe' },
    @{ Project = 'AmigaVirusScan.Cli';     Exe = 'amigavirusscan-cli.exe' }
)

# An .exe that is running cannot be replaced. Say so now, not after minutes of building. Nothing is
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

    # ------------------------------------------------------------ one .exe for each program
    New-Item -ItemType Directory -Force $Output | Out-Null
    foreach ($p in $programs) {
        # A folder of its own for each program, emptied first, so that every file found in it was
        # made by this publish and a loose file cannot hide among older ones.
        $stage = Join-Path $root "$($p.Project)/bin/Release/publish-$runtime"
        if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }

        $publishArgs = @($p.Project, '-c', 'Release', '-r', $runtime, '-o', $stage, '-nodeReuse:false')
        if ($Version) { $publishArgs += "-p:Version=$Version" }
        dotnet publish @publishArgs
        if ($LASTEXITCODE -ne 0) { throw "the publish of $($p.Project) failed" }

        $files = @(Get-ChildItem $stage -Recurse -File)
        if ($files.Count -ne 1 -or $files[0].Name -ne $p.Exe) {
            throw "$($p.Project) must come out as the one file $($p.Exe), but the publish made: $($files.Name -join ', ')"
        }
        if ($Version) {
            $stamped = $files[0].VersionInfo.ProductVersion
            if (($stamped -split '\+')[0] -ne $Version) { throw "$($p.Exe) says version $stamped, not $Version" }
        }
        Copy-Item $files[0].FullName (Join-Path $Output $p.Exe) -Force
        Remove-Item $stage -Recurse -Force
    }

    # The command-line program can prove that it starts; the window program would open a window.
    & (Join-Path $Output 'amigavirusscan-cli.exe') version
    if ($LASTEXITCODE -ne 0) { throw 'amigavirusscan-cli.exe does not start' }

    ''
    'One file each:'
    foreach ($p in $programs) {
        $file = Get-Item (Join-Path $Output $p.Exe)
        '  {0,-24} {1,6:N1} MB  {2}' -f $file.Name, ($file.Length / 1MB), $file.FullName
    }
}
finally { Pop-Location }
