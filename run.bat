@echo off
REM JDE Extension Packager - first run creates a local virtual environment.
setlocal
cd /d "%~dp0"

if not exist ".venv" (
  echo Creating the local environment...
  python -m venv .venv || goto :err
  ".venv\Scripts\python.exe" -m pip install --quiet --upgrade pip || goto :err
  ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt || goto :err
)

".venv\Scripts\python.exe" app.py
goto :eof

:err
echo.
echo Setup failed. Confirm Python 3.9 or later is installed and on PATH.
pause
