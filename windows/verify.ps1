Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$state = Invoke-RestMethod -Uri 'http://127.0.0.1:8788/api/state'
$dashboard = Invoke-RestMethod -Uri 'http://127.0.0.1:8788/api/dashboard'
$update = Invoke-RestMethod -Uri 'http://127.0.0.1:8788/api/update/check'
if (-not $state.zapret.running) { throw 'zapret2 is not running.' }
if ($state.tasks | Where-Object { $_.status -in @('running','queued') }) {
    Write-Host 'Panel task queue is active.'
}
Write-Host ("Engine installed: {0}; latest: {1}; update available: {2}" -f $update.installed, $update.latest, $update.available)
Write-Host ("Hosts: {0}; services: {1}; score: {2}%" -f $dashboard.totals.hosts, $dashboard.totals.services, $dashboard.totals.score)
