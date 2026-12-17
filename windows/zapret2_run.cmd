@echo off
title zapret2 -- ZAPRET RABOTAET. Zakroyte eto okno chtoby vyklyuchit
color 0A
cd /d "%~dp0zapret-winws"

net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo  Zapros prav administratora...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

rem --- podchistka posle proshlogo zapuska / blockcheck2 ---
rem gasim starye storozha, inache oni ub'yut tol'ko chto zapushchennyy winws2
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*watchdog.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
taskkill /F /IM winws2.exe >nul 2>&1
sc stop windivert >nul 2>&1
sc delete windivert >nul 2>&1

rem --- storozh: sledit za ETIM oknom. Zakryli okno - winws2 ubit, drayver vygruzhen ---
rem PID okna NE vychislyaem cherez "for /f" - tam roditelem stanovitsya vremennyy cmd.exe,
rem kotoryy umiraet mgnovenno, i storozh ubival winws2 srazu posle starta.
rem "start" porozhdaet powershell napryamuyu ot ETOGO cmd.exe, poetomu storozh
rem sam korrektno opredelyaet svoego roditelya.
start "" /min powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0watchdog.ps1"

echo.
echo  ============================================================
echo   zapret2 / winws2 -- obhod DPI
echo   Spiski hostov: %~dp0zapret-winws\files\
echo.
echo   ZAKROYTE ETO OKNO (ili Ctrl+C) chtoby vyklyuchit zapret.
echo  ============================================================
echo.

rem --- esli panel sgenerirovala argumenty - berem ih (panel = istochnik pravdy) ---
rem esli fayla net ili on pust, rabotaet vstroennyy preset nizhe
set "ARGSFILE=%~dp0panel\data\winws2.args"
set "RUNLOG=%~dp0zapret2_run.log"
if exist "%ARGSFILE%" (
    for %%A in ("%ARGSFILE%") do set "ARGSSIZE=%%~zA"
)
if defined ARGSSIZE if not "%ARGSSIZE%"=="0" (
    echo  Preset iz paneli upravleniya.
    echo.
    echo [%date% %time%] preset iz paneli>%RUNLOG%
    echo winws2.exe @"%ARGSFILE%">>%RUNLOG%
    winws2.exe @"%ARGSFILE%" >>%RUNLOG% 2>&1
    goto :after_winws
)

echo  Vstroennyy preset ^(panel ne zapuskalas^).
echo.
echo [%date% %time%] vstroennyy preset>%RUNLOG%
winws2.exe ^
--wf-tcp-out=80,443 --wf-udp-out=443 ^
--lua-init=@"%~dp0zapret-winws\lua\zapret-lib.lua" --lua-init=@"%~dp0zapret-winws\lua\zapret-antidpi.lua" ^
--blob=quic_google:@"%~dp0zapret-winws\files\quic_initial_www_google_com.bin" ^
--filter-tcp=80 --filter-l7=http ^
  --out-range=-d10 ^
  --payload=http_req ^
   --lua-desync=fakeddisorder:pos=method+2,midsld:tcp_ts=-1000 ^
  --new ^
--filter-tcp=443 --filter-l7=tls ^
  --lua-desync=wssize:wsize=1:scale=6 ^
  --payload=tls_client_hello ^
   --lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,dupsid,padencap:repeats=1 ^
  --new ^
--filter-udp=443 --filter-l7=quic ^
  --payload=quic_initial ^
   --lua-desync=fake:blob=quic_google:repeats=11 ^
  --new ^
--filter-udp=443 --filter-l7=quic ^
  --payload=quic_initial ^
   --lua-desync=fake:blob=fake_default_quic:repeats=11

:after_winws
rem --- shtatnyy vyhod (Ctrl+C ili oshibka) ---
echo.
echo  winws2 zavershen, vygruzhayu drayver...
taskkill /F /IM winws2.exe >nul 2>&1
sc stop windivert >nul 2>&1
sc delete windivert >nul 2>&1
echo  ZAPRET VYKLYUCHEN.
timeout /t 3 >nul
