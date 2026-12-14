@echo off
REM ============================================================================
REM  Compila CertDiscovery.exe  ->  dist\CertDiscovery\CertDiscovery.exe
REM  Usa el Python que ya tengas instalado (3.10 o mas nuevo, con tkinter).
REM  Orden de busqueda:
REM    1. compilar.bat "C:\ruta\python.exe"     (argumento opcional)
REM    2. variable de entorno PYTHON
REM    3. lanzador py  (elige la version 3.x mas nueva instalada)
REM    4. python del PATH  (se ignora el atajo de la Microsoft Store)
REM  Las dependencias se instalan en .build-venv (no toca tu Python global).
REM  Los archivos temporales de PyInstaller van a %LOCALAPPDATA%\CertDiscovery-build
REM  (carpeta nueva en cada corrida) para que un build\ bloqueado por el antivirus,
REM  OneDrive o el Explorador no tumbe la compilacion.
REM  Opcion /nopause al final para usarlo desde otro script o CI.
REM ============================================================================
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "CHECK=import sys, tkinter; sys.exit(0 if sys.version_info >= (3, 10) else 3)"
set "PY="
set "NOPAUSE="
for %%A in (%*) do if /I "%%~A"=="/nopause" set "NOPAUSE=1"

if not "%~1"=="" if /I not "%~1"=="/nopause" (
    "%~1" -c "%CHECK%" >nul 2>&1 && set PY="%~1"
    if not defined PY ( echo El Python indicado no sirve: "%~1" & goto :badpy )
)
if not defined PY if defined PYTHON (
    "%PYTHON%" -c "%CHECK%" >nul 2>&1 && set PY="%PYTHON%"
)
if not defined PY (
    where py >nul 2>&1 && py -3 -c "%CHECK%" >nul 2>&1 && set "PY=py -3"
)
if not defined PY (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        if not defined PY (
            echo %%P | find /I "WindowsApps" >nul || (
                "%%P" -c "%CHECK%" >nul 2>&1 && set PY="%%P"
            )
        )
    )
)
if not defined PY goto :nopy

REM (sin for /f: rompe con rutas entre comillas como "C:\Program Files\...")
%PY% -c "import sys; print(sys.version.split()[0])" > "%TEMP%\certdiscovery_pyver.txt" || goto :err
set /p PYVER=<"%TEMP%\certdiscovery_pyver.txt"
del "%TEMP%\certdiscovery_pyver.txt" >nul 2>&1
echo Usando Python %PYVER%  [%PY%]

REM --- No se puede compilar con el .exe abierto: Windows bloquea dist\CertDiscovery ---
tasklist /FI "IMAGENAME eq CertDiscovery.exe" 2>nul | find /I "CertDiscovery.exe" >nul && (
    echo CertDiscovery.exe esta en ejecucion. Cierrelo, o detenga la tarea programada que lo usa, y vuelva a compilar.
    goto :err
)

REM --- Entorno de compilacion aislado (se recrea si cambio la version de Python) ---
set "VENV=.build-venv"
set "STAMP=%VENV%\python-version.txt"
set "OLDVER="
if exist "%STAMP%" set /p OLDVER=<"%STAMP%"
if not "%OLDVER%"=="%PYVER%" if exist "%VENV%" (
    echo La version de Python cambio ^(%OLDVER% -^> %PYVER%^); se recrea %VENV%...
    call :rmdir_retry "%VENV%"
    if exist "%VENV%" (
        echo No se pudo borrar %VENV%. Cierre consolas o editores que lo usen y reintente.
        goto :err
    )
)
if not exist "%VENV%\Scripts\python.exe" (
    %PY% -m venv "%VENV%" || goto :err
    > "%STAMP%" echo %PYVER%
)
set "VPY=%VENV%\Scripts\python.exe"
"%VPY%" -m pip install --disable-pip-version-check -q --upgrade pip || goto :err
"%VPY%" -m pip install --disable-pip-version-check -q --upgrade pyinstaller "cryptography>=42" || goto :err

if not exist "CertDiscovery.spec" ( echo Falta CertDiscovery.spec junto a este archivo. & goto :err )
if not exist "images\Logo.png" echo AVISO: no se encontro la carpeta images\ ; el .exe saldra sin logo ni icono.

REM --- build\ viejo dentro del proyecto: se intenta borrar, pero ya no se usa ---
if exist "build" (
    call :rmdir_retry "build"
    if exist "build" echo AVISO: build\ sigue bloqueado por otro proceso; se ignora, ya no se usa.
)

REM --- dist\CertDiscovery debe poder reemplazarse ---
if exist "dist\CertDiscovery" (
    call :rmdir_retry "dist\CertDiscovery"
    if exist "dist\CertDiscovery" (
        echo No se pudo borrar dist\CertDiscovery. Cierre el .exe, ventanas del Explorador en esa carpeta
        echo o cualquier programa que tenga abierto un archivo de ahi, y reintente.
        goto :err
    )
)

REM --- Carpeta de trabajo nueva en cada corrida, fuera del proyecto ---
set "WORKROOT=%LOCALAPPDATA%\CertDiscovery-build"
set "WORK=%WORKROOT%\%RANDOM%%RANDOM%"
if not exist "%WORKROOT%" mkdir "%WORKROOT%" || goto :err
REM limpia corridas anteriores que no esten bloqueadas
for /d %%D in ("%WORKROOT%\*") do rmdir /s /q "%%D" >nul 2>&1

"%VPY%" -m PyInstaller --noconfirm --clean --workpath "%WORK%" CertDiscovery.spec || goto :err

rmdir /s /q "%WORK%" >nul 2>&1

REM Firma opcional con el certificado de firma de codigo de Banco Base (evita avisos de SmartScreen/antivirus):
REM signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /n "Banco Base" dist\CertDiscovery\CertDiscovery.exe

echo.
echo Listo: dist\CertDiscovery\CertDiscovery.exe
echo Copie la carpeta dist\CertDiscovery completa; el .exe necesita los archivos que estan a su lado.
echo Las tareas programadas desde el .exe llaman a "CertDiscovery.exe --run-saved <id>".
if not defined NOPAUSE pause
exit /b 0

REM ----------------------------------------------------------------------------
REM  :rmdir_retry carpeta  ->  quita solo-lectura y reintenta 5 veces (antivirus)
REM ----------------------------------------------------------------------------
:rmdir_retry
if not exist "%~1" exit /b 0
attrib -r -s -h "%~1\*" /s /d >nul 2>&1
for /l %%i in (1,1,5) do (
    if exist "%~1" (
        rmdir /s /q "%~1" >nul 2>&1
        if exist "%~1" timeout /t 2 /nobreak >nul
    )
)
exit /b 0

:nopy
echo No se encontro un Python 3.10+ con tkinter.
echo Instale Python desde python.org (marque "tcl/tk and IDLE" y "py launcher"), o indique la ruta:
echo     compilar.bat "C:\Ruta\a\python.exe"
goto :fail
:badpy
echo Debe ser Python 3.10 o mas nuevo e incluir tkinter.
goto :fail
:err
echo.
echo Fallo la compilacion. Revise los mensajes de arriba.
:fail
if not defined NOPAUSE pause
exit /b 1
