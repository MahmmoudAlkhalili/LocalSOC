@echo off
setlocal
cd /d "%~dp0"

if not defined OLLAMA_MODELS set "OLLAMA_MODELS=D:\OllamaModels"
set "OLLAMA_HOST=127.0.0.1:11434"

if exist "D:\Tools\Ollama\ollama.exe" (
    curl.exe -4 -s --max-time 1 http://127.0.0.1:11434/api/tags >nul 2>&1
    if errorlevel 1 (
        echo [LocalSOC] Starting portable Ollama from D:\Tools\Ollama ...
        start "LocalSOC-Ollama" /min "D:\Tools\Ollama\ollama.exe" serve
        timeout /t 2 /nobreak >nul
    )
)

if not exist ".venv\Scripts\python.exe" (
    echo Virtual environment not found. Run setup_localsoc.bat first.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m muharraqi --localsoc %*
