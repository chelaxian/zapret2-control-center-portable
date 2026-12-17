@echo off
rem Emergency stop: terminate winws2/blockcheck2 and unload WinDivert.
rem Request administrator rights when needed.

net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like 'C:\zapret2*' } | ForEach-Object { Write-Host ('killing ' + $_.ProcessId + ' ' + $_.ExecutablePath); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
taskkill /F /IM winws2.exe >nul 2>&1
sc stop windivert >nul 2>&1
sc delete windivert >nul 2>&1
echo.
echo  ZAPRET OSTANOVLEN, drayver vygruzhen.
timeout /t 3 >nul
