<#
.SYNOPSIS
  Packs the parts this program uses from three other RetroCore Labs repositories into a folder.

.DESCRIPTION
  RetroFrame (the window's look, the data folder), RetroIO (reads Amiga floppies and hard disks) and
  RetroCore (the emulated 68020) are not on nuget.org. src/nuget.config takes them from a folder, its
  source "local". This script fills that folder: from the checkouts that stand beside each other on a
  PC, or from the ones the build on GitHub makes. Only the projects this program needs are packed.

  Every package gets the version 0.1.0-local.<time>, so the newest is always the one that is used. On
  a PC, run "dotnet restore --force-evaluate" in src afterwards.

.PARAMETER From
  The folder that holds the checkouts RetroFrame, RetroIO and RetroCore. Default: the folder RCL four
  levels up, as in nuget.config.

.PARAMETER Output
  The folder the packages go to. Default: localfeed in the From folder.
#>
param(
    [string]$From = (Join-Path $PSScriptRoot '../../../../../RCL'),
    [string]$Output = ''
)

$ErrorActionPreference = 'Stop'
$From = (Resolve-Path $From).Path
if (-not $Output) { $Output = Join-Path $From 'localfeed' }
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)

# In the order they need each other.
$projects = @(
    'RetroFrame/src/RetroFrame.slnx',
    'RetroIO/src/RetroIO.Storage.Core/src/RetroIO.Storage.Core.csproj',
    'RetroIO/src/RetroIO.Storage.Utilities/src/RetroIO.Storage.Utilities.csproj',
    'RetroIO/src/RetroIO.Storage.Formats/src/RetroIO.Storage.Formats.csproj',
    'RetroCore/src/Core/RetroCore.Abstractions/src/RetroCore.Abstractions.csproj',
    'RetroCore/src/Core/RetroCore.Common/src/RetroCore.Common.csproj',
    'RetroCore/src/Debugger/RetroCore.Debugger.Abstractions/src/RetroCore.Debugger.Abstractions.csproj',
    'RetroCore/src/Core/RetroCore.CPU.Base/src/RetroCore.CPU.Base.csproj',
    'RetroCore/src/Core/RetroCore.SystemBus/src/RetroCore.SystemBus.csproj',
    'RetroCore/src/CPU/RetroCore.CPU.MC68K/src/RetroCore.CPU.MC68K.csproj'
)

$stamp = Get-Date -Format 'yyyyMMddHHmmss'
foreach ($project in $projects) {
    $path = Join-Path $From $project
    if (-not (Test-Path $path)) { throw "$path is not there. -From names the folder with the checkouts RetroFrame, RetroIO and RetroCore." }
    dotnet pack $path -c Release -nodeReuse:false -o $Output -p:VersionSuffix="local.$stamp"
    if ($LASTEXITCODE -ne 0) { throw "packing $project failed" }
}
"Packed as 0.1.0-local.$stamp into $Output"
