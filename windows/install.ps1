[CmdletBinding()]
param(
    [switch]$Upgrade
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$source = Split-Path -Parent $PSScriptRoot
$installRoot = 'C:\zapret2'
$panel = Join-Path $installRoot 'panel'
$engine = Join-Path $installRoot 'zapret-winws'
$taskName = 'Zapret2PanelAutostart'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell window.'
}

New-Item -ItemType Directory -Force -Path $installRoot, $panel, $engine | Out-Null

function Copy-Tree {
    param([string]$Source, [string]$Destination)
    if (-not (Test-Path -LiteralPath $Source)) { throw "Missing source: $Source" }
    Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force
}

$venvRoot = Join-Path $installRoot '.venv'
$panelPython = Join-Path $venvRoot 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $panelPython)) {
    & python -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.10 or newer is required on PATH.' }
    & python -m venv $venvRoot
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $panelPython)) { throw 'Creating the panel virtual environment failed.' }
}
& $panelPython -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'
if ($LASTEXITCODE -ne 0) { throw 'The panel virtual environment requires Python 3.10 or newer.' }
& $panelPython -m pip install -r (Join-Path $source 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Installing the panel dependencies failed.' }

foreach ($name in @('access_gateway.py','api.py','blockcheck_fallback.py','catalog.py','catalog_sources.py','dns_catalog.py','dns_catalog_refresh.py','dns_manager.py','engine.py','find_subdomains.py','iplist_checks.py','iplist_matching.py','peer_sync.py','probe.py','request_log.py','server.py','strategies.py','strategy_import.py','updater.py')) {
    Copy-Tree -Source (Join-Path $source "panel\$name") -Destination $panel
}
foreach ($name in @('app.css','app.js','index.html')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $panel 'static') | Out-Null
    Copy-Tree -Source (Join-Path $source "panel\static\$name") -Destination (Join-Path $panel 'static')
}
foreach ($name in @('panel_run.cmd','zapret2_run.cmd','stop_all.cmd','update-check.ps1','watchdog.ps1')) {
    Copy-Tree -Source (Join-Path $source "windows\$name") -Destination $installRoot
}

if (-not $Upgrade -and -not (Test-Path -LiteralPath (Join-Path $engine 'winws2.exe'))) {
    $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/bol-van/zapret2/releases/latest' -Headers @{ 'User-Agent' = 'zapret2-control-panel' }
    $tag = [string]$release.tag_name
    if ($release.draft -or $release.prerelease -or $tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$') {
        throw 'The latest official zapret2 release is not a stable version.'
    }
    $archive = @($release.assets | Where-Object { $_.name -eq "zapret2-$tag.zip" })[0]
    if (-not $archive) { throw "Official Windows archive for $tag was not found." }
    if ($archive.digest -notmatch '^sha256:[0-9a-f]{64}$') { throw 'GitHub did not provide a SHA-256 digest.' }

    $temporary = Join-Path ([IO.Path]::GetTempPath()) ("zapret2-install-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temporary | Out-Null
    try {
        $zipPath = Join-Path $temporary "zapret2-$tag.zip"
        Invoke-WebRequest -Uri $archive.browser_download_url -OutFile $zipPath
        $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $archive.digest.Substring(7).ToLowerInvariant()) { throw 'SHA-256 verification failed.' }
        Expand-Archive -LiteralPath $zipPath -DestinationPath $temporary
        $releaseRoot = Join-Path $temporary "zapret2-$tag"
        foreach ($name in @('winws2.exe','cygwin1.dll','WinDivert.dll','WinDivert64.sys')) {
            $file = Join-Path $releaseRoot "binaries\windows-x86_64\$name"
            if (-not (Test-Path -LiteralPath $file)) { throw "Official release is missing $name." }
            Copy-Item -LiteralPath $file -Destination $engine -Force
        }
        New-Item -ItemType Directory -Force -Path (Join-Path $engine 'lua') | Out-Null
        Copy-Item -Path (Join-Path $releaseRoot 'lua\*.lua') -Destination (Join-Path $engine 'lua') -Force
        New-Item -ItemType Directory -Force -Path (Join-Path $engine 'files') | Out-Null
        $quicBlob = Join-Path $releaseRoot 'files\quic_initial_www_google_com.bin'
        if (Test-Path -LiteralPath $quicBlob) {
            Copy-Item -LiteralPath $quicBlob -Destination (Join-Path $engine 'files') -Force
        }
    }
    finally {
        Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction SilentlyContinue
    }
}

& $panelPython -m compileall -q $panel
if ($LASTEXITCODE -ne 0) { throw "Python syntax check failed." }
if (Get-Command node -ErrorAction SilentlyContinue) {
    node --check (Join-Path $panel 'static\app.js')
    Write-Host 'JavaScript syntax check: OK'
}

$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument '/d /c "C:\zapret2\panel_run.cmd"' -WorkingDirectory $installRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 3

$state = Invoke-RestMethod -Uri 'http://127.0.0.1:8788/api/state'
if (-not $state.zapret.running) { throw 'The panel API answered, but zapret2 is not running.' }
Write-Host 'Installation complete.'
Write-Host 'Panel: http://127.0.0.1:8788/'
Write-Host "Startup task: $taskName"
