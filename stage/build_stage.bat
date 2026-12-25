@echo off
setlocal
cd /d "%~dp0.."

:: ================================================================
:: build_stage.bat - builds the Void auto-update stage + activation tool
::   build\void_stage.exe     (GUI, static CRT)  -> encrypt as USB client.bin
::   build\void_activate.exe  (console, static)  -> customer activation tool
:: ================================================================

if not defined VCVARS set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
    echo [!] vcvars64.bat not found: %VCVARS%
    exit /b 1
)
call "%VCVARS%" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0.."

if not exist "build" mkdir build

echo [1/2] Building build\void_stage.exe ...
cl /nologo /O2 /MT /EHsc /W3 /utf-8 /Fo"build\void_stage.obj" /Fe"build\void_stage.exe" stage\void_stage.cpp
if errorlevel 1 (
    echo [-] void_stage.exe build FAILED
    exit /b 1
)

echo [2/2] Building build\void_activate.exe ...
cl /nologo /O2 /MT /EHsc /W3 /utf-8 /DVOID_ACTIVATE_TOOL /Fo"build\void_activate.obj" /Fe"build\void_activate.exe" stage\void_activate.cpp
if errorlevel 1 (
    echo [-] void_activate.exe build FAILED
    exit /b 1
)

echo [+] build\void_stage.exe
echo [+] build\void_activate.exe
exit /b 0
