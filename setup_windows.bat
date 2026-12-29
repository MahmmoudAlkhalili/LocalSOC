@echo off
setlocal
cd /d "%~dp0"
py -3.13 --version >nul 2>&1
if errorlevel 1 (
    echo Python 3.13 is required. Install it with the Python launcher, then retry.
    pause
    exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
    py -3.13 -m venv .venv
    if errorlevel 1 goto failed
)
echo Installing project dependencies. Internet access is required for this step.
".venv\Scripts\python.exe" -m pip install -e ".[live,web,telemetry,control,files,browser,operator,video,ptt,dev]"
if errorlevel 1 goto failed
if not exist ".env" copy /y ".env.example" ".env" >nul
echo.
echo Setup complete. Add your GEMINI_API_KEY to .env, then run start_windows.bat.
echo For desktop browser automation only, optionally run:
echo   .venv\Scripts\python.exe -m playwright install chromium
echo Android phone control also needs an existing ADB installation and an authorized device.
pause
exit /b 0
:failed
echo Setup failed. Read the error above before retrying.
pause
exit /b 1
