@echo off
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 goto python
py -3 server.py --live --open %*
goto done
:python
python server.py --live --open %*
:done
if errorlevel 1 pause
