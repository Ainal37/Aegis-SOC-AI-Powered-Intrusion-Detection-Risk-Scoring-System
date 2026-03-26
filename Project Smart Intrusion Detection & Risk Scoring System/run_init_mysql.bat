@echo off
REM Run from project root. Delegates to ids-system layer.
cd /d "%~dp0ids-system"
if exist run_init_mysql.bat (
  call run_init_mysql.bat
) else (
  echo ERROR: ids-system\run_init_mysql.bat not found.
  exit /b 1
)
