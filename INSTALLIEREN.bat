@echo off
chcp 65001 >nul
title Mein Mailprogramm - Einrichtung
cd /d "%~dp0"
echo.
echo  ==========================================================
echo     Mein Mailprogramm wird eingerichtet
echo  ==========================================================
echo.

call :findpy
if defined PY goto :install

echo  Python fehlt noch und wird jetzt automatisch installiert.
echo  Das kann ein paar Minuten dauern. Bitte warten ...
echo.
where winget >nul 2>nul
if %errorlevel%==0 (
    winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements
    call :findpy
)
if defined PY goto :install

echo  Lade Python direkt von python.org herunter ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol='Tls12'; Invoke-WebRequest -UseBasicParsing -Uri 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe' -OutFile ($env:TEMP + '\mailprogramm-python.exe')"
if exist "%TEMP%\mailprogramm-python.exe" (
    "%TEMP%\mailprogramm-python.exe" /quiet InstallAllUsers=0 PrependPath=1 Include_launcher=1 Include_test=0
    del "%TEMP%\mailprogramm-python.exe" >nul 2>nul
)
call :findpy
if defined PY goto :install

echo.
echo  Python konnte nicht automatisch installiert werden.
echo  Bitte Python von https://www.python.org/downloads/ installieren
echo  (Haken bei "Add python.exe to PATH" setzen) und danach
echo  diese Datei erneut doppelklicken.
start "" https://www.python.org/downloads/
echo.
pause
exit /b 1

:install
echo  Python gefunden: %PY%
echo.
"%PY%" "%~dp0installieren.py"
if errorlevel 1 (
    echo.
    echo  Bei der Einrichtung ist ein Fehler aufgetreten.
    pause
    exit /b 1
)
echo.
echo  ==========================================================
echo     Fertig! Ab jetzt startest du das Programm ueber das
echo     Symbol "Mein Mailprogramm" auf dem Desktop.
echo  ==========================================================
echo.
echo  Dieses Fenster schliesst sich gleich von selbst.
timeout /t 12 >nul
exit /b 0

:findpy
set "PY="
for /f "delims=" %%P in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do call :checkpy "%%P"
if defined PY exit /b 0
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do call :checkpy "%%D\python.exe"
if defined PY exit /b 0
for /d %%D in ("%ProgramFiles%\Python3*") do call :checkpy "%%D\python.exe"
exit /b 0

:checkpy
if defined PY exit /b 0
if not exist "%~1" exit /b 0
"%~1" -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if %errorlevel%==0 set "PY=%~1"
exit /b 0
