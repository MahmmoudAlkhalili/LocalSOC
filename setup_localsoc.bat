@echo off
setlocal
cd /d "%~dp0"

if not exist ".tmp\pip_cache" mkdir ".tmp\pip_cache"
set "TMP=%~dp0.tmp"
set "TEMP=%~dp0.tmp"
set "PIP_CACHE_DIR=%~dp0.tmp\pip_cache"
set "PIP_DEFAULT_TIMEOUT=120"
set "PIP_RETRIES=10"
if not defined OLLAMA_MODELS set "OLLAMA_MODELS=D:\OllamaModels"

echo [LocalSOC] Creating Python virtual environment (.venv) on D:...
if not exist ".venv\Scripts\python.exe" (
    py -3.13 -m venv --system-site-packages .venv || py -m venv --system-site-packages .venv || python -m venv --system-site-packages .venv
)

echo [LocalSOC] Installing Muharraqi with LocalSOC extras (Streamlit + psutil + dev)...
".venv\Scripts\python.exe" -m pip install --no-build-isolation -e ".[soc,files,dev]"

echo.
echo [LocalSOC] Readiness check:
".venv\Scripts\python.exe" -m muharraqi --localsoc-check

echo.
echo Done! Next steps:
echo   1. Install Ollama (https://ollama.com/download)
echo   2. Store Ollama models on D: (to keep C: free):
echo        setx OLLAMA_MODELS "D:\OllamaModels"
echo   3. Pull a small offline model:
echo        ollama pull qwen2.5:3b
echo   4. Launch the LocalSOC Analyst Console: start_localsoc.bat
pause
