@echo off
cd /d "%~dp0backend"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 scripts\init_mysql.py
) else (
  python scripts\init_mysql.py
)
pause
