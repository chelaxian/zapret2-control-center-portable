@echo off
chcp 65001 >nul
title Panel upravleniya zapret2 -- zakroyte okno chtoby ostanovit panel
color 0B

rem --- prava administratora nuzhny: panel upravlyaet winws2 i drayverom WinDivert ---
net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo  Zapros prav administratora...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)


rem --- use the same isolated Python environment as install.ps1 ---
set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo  Panel Python not found. Run windows\install.ps1 first.
    exit /b 1
)

rem --- tolko odin ekzemplyar paneli: ubiraem staryi listener etogo porta ---
powershell -NoProfile -Command "$listeners = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 8788 -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -gt 0 }; foreach ($listener in $listeners) { $process = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $listener.OwningProcess); if ($process.Name -match '^(python|pythonw)[.]exe$' -and $process.CommandLine -like '*zapret2*panel*server.py*') { Stop-Process -Id $process.ProcessId -Force } }"
rem Optional: comma-separated IPv4 prefixes of your Smart-DNS provider pool
rem set "ZAPRET_SMARTDNS_IP_PREFIXES=203.0.113."

echo.
echo  Python: %PY%
echo  Panel otkroetsya v brauzere avtomaticheski.
echo.

"%PY%" "%~dp0panel\server.py"

echo.
echo  Panel ostanovlena.
echo  Vnimanie: esli zapret byl zapushchen, on prodolzhaet rabotat'.
echo  Chtoby vyklyuchit' ego polnostyu - zapustite stop_all.cmd
timeout /t 5 >nul
