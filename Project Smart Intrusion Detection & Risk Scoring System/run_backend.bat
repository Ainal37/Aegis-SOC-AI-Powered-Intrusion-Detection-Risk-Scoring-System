@echo off
REM Run from project root. Delegates to ids-system\run_backend.bat
cd /d "%~dp0ids-system"
if not exist run_backend.bat (
  echo ERROR: ids-system\run_backend.bat not found.
  exit /b 1
)
call run_backend.bat
