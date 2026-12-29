@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Run setup_windows.bat first, then add your API key to .env.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m muharraqi.app.phone
if errorlevel 1 (
    echo Muharraqi stopped with an error. Review the message above.
    pause
    exit /b 1
)
