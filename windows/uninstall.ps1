[CmdletBinding()]
param(
    [switch]$RemoveCode,
    [switch]$RemoveEngine
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell window.'
}

Unregister-ScheduledTask -TaskName 'Zapret2PanelAutostart' -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object {
    $_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -like '*C:\zapret2\panel\server.py*'
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

if ($RemoveEngine) {
    & 'C:\zapret2\stop_all.cmd' 2>$null
    Start-Sleep -Seconds 2
}

if ($RemoveCode) { Remove-Item -LiteralPath 'C:\zapret2\panel' -Recurse -Force }
if ($RemoveEngine) { Remove-Item -LiteralPath 'C:\zapret2\zapret-winws' -Recurse -Force }
Write-Host 'Panel startup removed. Use -RemoveCode and -RemoveEngine to delete files explicitly.'
