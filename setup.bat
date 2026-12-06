@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================================
echo   PhishGuard - Windows Environment Setup
echo ============================================================
echo.

set "PYTHON_CMD="

if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
    set "PYTHON_CMD=%LOCALAPPDATA%\Python\bin\python.exe"
) else (
    python --version >nul 2>&1
    if !errorlevel! equ 0 (
        set "PYTHON_CMD=python"
    ) else (
        py -3 --version >nul 2>&1
        if !errorlevel! equ 0 (
            set "PYTHON_CMD=py -3"
        )
    )
)

if "%PYTHON_CMD%"=="" (
    echo [ERROR] Could not locate a working Python installation.
    echo Please install Python 3.10+ and run setup.bat again.
    pause
    exit /b 1
)

echo [1/4] Using Python: %PYTHON_CMD%

if not exist "venv\Scripts\python.exe" (
    echo [2/4] Creating virtual environment in .\venv ...
    "%PYTHON_CMD%" -m venv venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
) else (
    echo [2/4] Virtual environment already exists.
)

echo [3/4] Installing dependencies from requirements.txt ...
"venv\Scripts\python.exe" -m pip install --upgrade pip
"venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies. Check your internet connection and try again.
    pause
    exit /b 1
)

echo [4/4] Initializing SQLite database ...
"venv\Scripts\python.exe" -c "from database import init_db; init_db(); print('Database initialized successfully.')"
if errorlevel 1 (
    echo [ERROR] Failed to initialize SQLite database.
    pause
    exit /b 1
)

echo.
echo Setup completed successfully! Run run.bat to start PhishGuard.
pause
