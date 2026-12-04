@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Virtual environment not found. Please run: python -m venv .venv ^&^& .venv\Scripts\pip install -r requirements.txt
    pause
    exit /b 1
)
echo Starting NetGuard Super Admin on http://127.0.0.1:5000/admin ...
echo Connecting to database... Browser will open automatically once ready.
set NETGUARD_OPEN_BROWSER=1
set NETGUARD_OPEN_PATH=/admin
".venv\Scripts\python.exe" app.py
if errorlevel 1 (
    echo.
    echo NetGuard failed to start. Check the error above.
    pause
)
