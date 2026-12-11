@echo off
setlocal
cd /d "%~dp0\.."

echo [STEP 1/2] Building standalone executable via scripts\build_exe.bat...
call "scripts\build_exe.bat"
if errorlevel 1 (
    echo [ERROR] Executable build failed. Aborting installer build.
    exit /b 1
)

echo [STEP 2/2] Locating Inno Setup 6 Compiler...
set "ISCC_EXE="

if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC_EXE=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC_EXE if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC_EXE=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC_EXE if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC_EXE=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC_EXE (
    for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do set "ISCC_EXE=%%I"
)

if not defined ISCC_EXE goto :no_iscc

echo [INFO] Found ISCC.exe at: "%ISCC_EXE%"
"%ISCC_EXE%" "installer\setup.iss"
if errorlevel 1 (
    echo [ERROR] Inno Setup compilation failed.
    endlocal
    exit /b 1
)

echo [SUCCESS] Windows Installer built at: dist_installer\LocalPortSniffer_Setup.exe
endlocal
exit /b 0

:no_iscc
echo.
echo [NOTICE] Inno Setup 6 (ISCC.exe) was not found on this machine.
echo [NOTICE] Your standalone Windows executable is ready at: dist\LocalPortSniffer.exe
echo [NOTICE] To compile the Windows Setup Installer, install Inno Setup 6 from:
echo          https://jrsoftware.org/isdl.php
echo          Then re-run scripts\build_installer.bat.
endlocal
exit /b 0
