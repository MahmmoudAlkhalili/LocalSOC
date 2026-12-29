@echo off
setlocal
cd /d "%~dp0"

set "OLLAMA_DIR=D:\Tools\Ollama"
set "OLLAMA_MODELS=D:\OllamaModels"
set "MODEL_NAME=%~1"
if "%MODEL_NAME%"=="" set "MODEL_NAME=qwen2.5:3b"

if not exist "%OLLAMA_DIR%" mkdir "%OLLAMA_DIR%"
if not exist "%OLLAMA_MODELS%" mkdir "%OLLAMA_MODELS%"

echo [LocalSOC] Ensuring persistent OLLAMA_MODELS=%OLLAMA_MODELS% (keeps C: drive free)...
setx OLLAMA_MODELS "%OLLAMA_MODELS%" >nul

if not exist "%OLLAMA_DIR%\ollama.exe" (
    echo [ERROR] ollama.exe not found in %OLLAMA_DIR%.
    echo Download portable Ollama from https://github.com/ollama/ollama/releases into %OLLAMA_DIR%.
    pause
    exit /b 1
)

echo [LocalSOC] Starting local Ollama server on 127.0.0.1:11434 (models in %OLLAMA_MODELS%)...
set "OLLAMA_HOST=127.0.0.1:11434"
start "LocalSOC-Ollama" /min "%OLLAMA_DIR%\ollama.exe" serve
timeout /t 3 /nobreak >nul

echo [LocalSOC] Pulling small offline model: %MODEL_NAME% ...
"%OLLAMA_DIR%\ollama.exe" pull "%MODEL_NAME%"

echo.
echo [LocalSOC] Installed models:
"%OLLAMA_DIR%\ollama.exe" list
echo.
echo Done! Now run start_localsoc.bat to launch the LocalSOC Analyst Console.
pause
