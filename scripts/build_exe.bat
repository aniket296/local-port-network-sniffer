@echo off
setlocal
cd /d "%~dp0\.."

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] .venv not found. Run run_local.bat or create .venv first.
    exit /b 1
)

call ".venv\Scripts\activate.bat"

echo [1/3] Running automated unit test suite (pytest)...
python -m pytest -v
if errorlevel 1 (
    echo [ERROR] Unit tests failed. Aborting build.
    exit /b 1
)

echo [2/3] Ensuring assets\app_icon.ico is up to date...
python scripts\generate_icon.py
if errorlevel 1 (
    echo [ERROR] Failed to generate app_icon.ico.
    exit /b 1
)

echo [3/3] Building standalone Windows executable with PyInstaller...
pyinstaller --clean --noconfirm build_windows.spec
if errorlevel 1 (
    echo [ERROR] PyInstaller build failed.
    exit /b 1
)

if not exist "dist\LocalPortSniffer.exe" (
    echo [ERROR] Expected output dist\LocalPortSniffer.exe was not found.
    exit /b 1
)

echo [SUCCESS] Built standalone executable: dist\LocalPortSniffer.exe
endlocal
exit /b 0
