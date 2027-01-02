<#
.SYNOPSIS
  Makes the files people download from the two programs that build.ps1 made.

.DESCRIPTION
  Each program is one file. How it is handed out differs, because of what each system needs:

    Windows   the two .exe files as they are
    Linux     .tar.gz, which keeps the mark that says a file is a program. The one with the window
              program also has the icons and install.sh, which puts it in the application menu
    Mac       a .zip with AmigaVirusScan.app, as a Mac shows an icon only for an .app, and a .tar.gz with
              the command-line program

  Run it on the system the programs are for. The .app is signed without a certificate ("ad hoc"), which a
  Mac with Apple silicon needs to start it at all. The icons in src/packaging are drawn once from
  AmigaVirusScan.svg, not in the build.

.PARAMETER Version
  The version, written into the .app.

.PARAMETER Runtime
  win-x64, linux-x64, osx-x64 or osx-arm64.

.PARAMETER From
  The folder with the two programs. Default: publish in src, where build.ps1 puts them.

.PARAMETER Output
  The folder for the finished files. Default: release in src.
#>
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidateSet('win-x64', 'linux-x64', 'osx-x64', 'osx-arm64')][string]$Runtime,
    [string]$From = '',
    [string]$Output = ''
)

$ErrorActionPreference = 'Stop'
$src = Split-Path -Parent $PSScriptRoot
if (-not $Output) { $Output = Join-Path $src 'release' }
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if (-not $From) { $From = Join-Path $src 'publish' }
$window = "AmigaVirusScan.Desktop-$Runtime"
$cli = "amigavirusscan-$Runtime"
$built = if ($IsLinux) { 'linux-*' } elseif ($IsMacOS) { 'osx-*' } else { 'win-*' }
if ($Runtime -notlike $built) { throw "the files for $Runtime are made on that system" }

function Invoke-Checked([string]$Program, [string[]]$With) {
    & $Program @With
    if ($LASTEXITCODE -ne 0) { throw "$Program $($With -join ' ') failed" }
}

New-Item -ItemType Directory -Force $Output | Out-Null
$stage = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $stage | Out-Null
try {
    if ($Runtime -eq 'win-x64') {
        Copy-Item "$From/AmigaVirusScan.Desktop.exe" "$Output/$window.exe"
        Copy-Item "$From/amigavirusscan.exe" "$Output/$cli.exe"
        return
    }

    # The command-line program: a folder with the one file in it.
    New-Item -ItemType Directory "$stage/$cli" | Out-Null
    Copy-Item "$From/amigavirusscan" "$stage/$cli/"
    Invoke-Checked chmod @('755', "$stage/$cli/amigavirusscan")
    Invoke-Checked tar @('-C', $stage, '-czf', "$Output/$cli.tar.gz", $cli)

    if ($Runtime -eq 'linux-x64') {
        New-Item -ItemType Directory "$stage/$window/icons" | Out-Null
        Copy-Item "$From/AmigaVirusScan.Desktop", "$src/packaging/linux/install.sh", "$src/packaging/linux/io.github.retrocorelabs.amigavirusscan.desktop" "$stage/$window/"
        Copy-Item "$src/packaging/linux/icons/*.png" "$stage/$window/icons/"
        Copy-Item "$src/AmigaVirusScan.Desktop/Assets/AmigaVirusScan.svg" "$stage/$window/icons/amigavirusscan.svg"
        Invoke-Checked chmod @('755', "$stage/$window/AmigaVirusScan.Desktop", "$stage/$window/install.sh")
        Invoke-Checked tar @('-C', $stage, '-czf', "$Output/$window.tar.gz", $window)
        return
    }

    $app = "$stage/AmigaVirusScan.app"
    New-Item -ItemType Directory "$app/Contents/MacOS", "$app/Contents/Resources" | Out-Null
    Copy-Item "$From/AmigaVirusScan.Desktop" "$app/Contents/MacOS/"
    Invoke-Checked chmod @('755', "$app/Contents/MacOS/AmigaVirusScan.Desktop")
    Copy-Item "$src/packaging/macos/AmigaVirusScan.icns" "$app/Contents/Resources/"
    # A Mac takes only numbers here: 1.2.3-rc.1 becomes 1.2.3.
    $plist = (Get-Content "$src/packaging/macos/Info.plist" -Raw).Replace('__VERSION__', ($Version -split '-')[0])
    Set-Content "$app/Contents/Info.plist" $plist -NoNewline
    Invoke-Checked plutil @('-lint', "$app/Contents/Info.plist")
    Invoke-Checked iconutil @('-c', 'iconset', "$src/packaging/macos/AmigaVirusScan.icns", '-o', "$stage/check.iconset")
    Invoke-Checked codesign @('--force', '--deep', '--sign', '-', $app)
    Invoke-Checked codesign @('--verify', '--deep', '--strict', $app)
    Invoke-Checked ditto @('-c', '-k', '--keepParent', $app, "$Output/$window.zip")
}
finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
    Get-ChildItem $Output -File | ForEach-Object { '  {0,-42} {1,6:N1} MB' -f $_.Name, ($_.Length / 1MB) }
}
