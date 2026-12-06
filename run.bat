@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Starting PhishGuard - URL Security Analyzer
echo ============================================================
echo.

if not exist "venv\Scripts\python.exe" (
    echo [INFO] Virtual environment not found. Running setup.bat first...
    call "%~dp0setup.bat"
    if errorlevel 1 exit /b 1
)

call "venv\Scripts\activate.bat"

echo Initializing database if needed...
"venv\Scripts\python.exe" -c "from database import init_db; init_db()"
if errorlevel 1 (
    echo [ERROR] Database initialization failed.
    pause
    exit /b 1
)

echo Opening http://127.0.0.1:5000 in your default browser...
start "" http://127.0.0.1:5000

echo Starting Flask server (Press Ctrl+C to stop)...
"venv\Scripts\python.exe" app.py
pause
