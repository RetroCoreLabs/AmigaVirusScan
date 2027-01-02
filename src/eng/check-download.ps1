<#
.SYNOPSIS
  Unpacks the files eng/package.ps1 made, as a user does, and starts both programs from them.

.DESCRIPTION
  The command-line program is asked for its version. The window program is started and asked for its
  version through its MCP server, which answers only when the window is there. It is then closed, by its
  own process number. On Linux without a screen, run this with xvfb-run.

.PARAMETER Version
  The version both must say.

.PARAMETER Runtime
  win-x64, linux-x64, osx-x64 or osx-arm64.

.PARAMETER From
  The folder with the files. Default: release in src.
#>
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Runtime,
    [string]$From = (Join-Path (Split-Path -Parent $PSScriptRoot) 'release')
)

$ErrorActionPreference = 'Stop'
$From = (Resolve-Path $From).Path
$window = "$From/AmigaVirusScan.Desktop-$Runtime"
$cli = "$From/amigavirusscan-$Runtime"
$address = 'http://127.0.0.1:5723/mcp'

function Test-Port {
    $client = [Net.Sockets.TcpClient]::new()
    try { $client.Connect('127.0.0.1', 5723); $true } catch { $false } finally { $client.Dispose() }
}

# One call to the window program; the answer is the text of the event it sends.
function Invoke-Window([string]$Method, [hashtable]$With) {
    $body = @{ jsonrpc = '2.0'; id = 1; method = $Method; params = $With } | ConvertTo-Json -Depth 6
    Invoke-WebRequest $address -Method Post -Body $body -ContentType 'application/json' -Headers $script:headers -TimeoutSec 30
}

if (Test-Port) { throw 'port 5723 is taken: another AmigaVirusScan is running, and it would answer instead' }
$stage = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $stage | Out-Null
$process = $null
try {
    if ($Runtime -eq 'win-x64') {
        $windowProgram = "$window.exe"
        $cliProgram = "$cli.exe"
    }
    else {
        tar -C $stage -xzf "$cli.tar.gz"
        if ($LASTEXITCODE -ne 0) { throw 'the command-line download cannot be unpacked' }
        $cliProgram = "$stage/amigavirusscan-$Runtime/amigavirusscan"
        if ($Runtime -eq 'linux-x64') {
            tar -C $stage -xzf "$window.tar.gz"
            $windowProgram = "$stage/AmigaVirusScan.Desktop-$Runtime/AmigaVirusScan.Desktop"
        }
        else {
            ditto -x -k "$window.zip" $stage
            $windowProgram = "$stage/AmigaVirusScan.app/Contents/MacOS/AmigaVirusScan.Desktop"
        }
        if ($LASTEXITCODE -ne 0) { throw 'the window download cannot be unpacked' }
    }

    $said = & $cliProgram version
    if ($LASTEXITCODE -ne 0 -or "$said" -notlike "*amigavirusscan $Version*") { throw "the command-line program says: $said" }
    "the command-line program starts: $("$said".Split("`n")[0])"

    $process = Start-Process $windowProgram -PassThru
    $until = [DateTime]::UtcNow.AddSeconds(90)
    while (-not (Test-Port)) {
        if ($process.HasExited) { throw "the window program ended by itself, with code $($process.ExitCode)" }
        if ([DateTime]::UtcNow -gt $until) { throw 'the window program did not come up in 90 seconds' }
        Start-Sleep -Milliseconds 250
    }

    $headers = @{ Accept = 'application/json, text/event-stream' }
    $answer = Invoke-Window 'initialize' @{ protocolVersion = '2025-03-26'; capabilities = @{}; clientInfo = @{ name = 'check'; version = '1' } }
    $session = $answer.Headers['Mcp-Session-Id']
    if ($session) { $headers['Mcp-Session-Id'] = [string]$session }
    $state = (Invoke-Window 'tools/call' @{ name = 'ui_state'; arguments = @{} }).Content
    $json = ($state -split "`n" | Where-Object { $_ -like 'data:*' } | Select-Object -First 1).Substring(5) | ConvertFrom-Json
    $about = $json.result.content[0].text | ConvertFrom-Json
    if ($about.version -ne $Version) { throw "the window program says version $($about.version), not $Version" }
    if ($about.error) { throw "the window program shows an error: $($about.error)" }
    "the window program starts: $($about.title) $($about.version)"
}
finally {
    if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force; $process.WaitForExit(10000) | Out-Null }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $stage -Recurse -Force
}
