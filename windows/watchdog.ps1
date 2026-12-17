param([int]$ParentPid = 0)
# Storozh okna zapret2.
# Zapuskaetsya cherez "start" iz zapret2_run.cmd, poetomu ego roditel = imenno to okno.
# Zhdet zakrytiya okna, zatem gasit winws2 i vygruzhaet drayver WinDivert.
# NE polagaemsya na PID, poluchennyy cherez "for /f" - tam roditelem okazyvaetsya
# vremennyy cmd.exe, kotoryy umiraet srazu (eto ubivalo winws2 cherez sekundu posle starta).

$log = Join-Path $PSScriptRoot 'watchdog.log'
function Note([string]$m) {
    try { "{0}  pid={1}  {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $PID, $m |
          Out-File -FilePath $log -Append -Encoding utf8 } catch { }
}

if ($ParentPid -le 0) {
    try {
        $ParentPid = [int](Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
    } catch { $ParentPid = 0 }
}

if ($ParentPid -le 0) { Note 'parent pid ne opredelen - vyhod, nichego ne trogaem'; exit 1 }

$parent = Get-Process -Id $ParentPid -ErrorAction SilentlyContinue

# Predohranitel 1: roditel uzhe mertv - znachit nam peredali musor. Ne ubivaem nichego.
if (-not $parent) { Note "parent $ParentPid uzhe mertv - otkaz, winws2 ne trogaem"; exit 1 }

# Predohranitel 2: roditel dolzhen byt konsolnym oknom cmd.
if ($parent.ProcessName -ne 'cmd') {
    Note "parent $ParentPid eto '$($parent.ProcessName)', a ne cmd - otkaz"
    exit 1
}

Note "storozhu okno pid=$ParentPid"
try { Wait-Process -Id $ParentPid -ErrorAction Stop } catch { }
Note "okno $ParentPid zakryto - gasim winws2"

Start-Sleep -Milliseconds 500
Get-Process winws2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 700
& sc.exe stop windivert   | Out-Null
Start-Sleep -Milliseconds 500
& sc.exe delete windivert | Out-Null
Note 'winws2 ubit, drayver vygruzhen'
