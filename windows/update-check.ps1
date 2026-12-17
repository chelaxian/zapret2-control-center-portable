param([switch]$TestNotification)
$ErrorActionPreference = 'Stop'
$log = 'C:\zapret2\update-check.log'
function Write-Log([string]$message) {
    try { Add-Content -LiteralPath $log -Value "$(Get-Date -Format s) $message" -Encoding UTF8 } catch {}
}
function Show-Notice([string]$title, [string]$message) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $icon = New-Object System.Windows.Forms.NotifyIcon
    try {
        $icon.Icon = [System.Drawing.SystemIcons]::Information
        $icon.Visible = $true
        $icon.BalloonTipTitle = $title
        $icon.BalloonTipText = $message
        $icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info
        $icon.ShowBalloonTip(20000)
        Start-Sleep -Seconds 25
    } finally { $icon.Dispose() }
}
try {
    if ($TestNotification) {
        Show-Notice 'Zapret2' 'Update notification test. No action is required.'
        exit 0
    }
    $bytes = [IO.File]::ReadAllBytes('C:\zapret2\zapret-winws\winws2.exe')
    $binary = [Text.Encoding]::ASCII.GetString($bytes)
    $versions = @([regex]::Matches($binary, 'v\d+\.\d+\.\d+(?:\.\d+)?') | ForEach-Object { $_.Value } | Sort-Object -Unique)
    if ($versions.Count -ne 1) { throw 'Unable to identify a unique installed version in winws2.exe' }
    $installed = $versions[0]
    $release = $null
    for ($i = 0; $i -lt 3; $i++) {
        try {
            $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/bol-van/zapret2/releases/latest' -Headers @{'User-Agent'='Zapret2-update-check'; 'Accept'='application/vnd.github+json'} -TimeoutSec 20
            break
        } catch {
            if ($i -eq 2) { throw }
            Start-Sleep -Seconds 20
        }
    }
    $latest = [string]$release.tag_name
    if ($release.draft -or $release.prerelease -or $latest -notmatch '^v\d+\.\d+\.\d+(?:\.\d+)?$') { throw 'Unexpected release version' }
    $oldVersion = [version]($installed.Substring(1))
    $newVersion = [version]($latest.Substring(1))
    Write-Log "Installed $installed; latest $latest"
    if ($newVersion -gt $oldVersion) {
        Show-Notice 'Zapret2 update available' "Installed: $installed. Latest: $latest. github.com/bol-van/zapret2/releases"
    }
} catch {
    Write-Log "Check failed: $($_.Exception.Message)"
    exit 1
}
