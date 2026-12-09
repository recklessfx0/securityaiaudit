@echo off
rem Windows launcher for audit.py: finds a real Python 3.8+ and forwards all arguments.
rem Usage: security-audit\tooling\audit.cmd modules .
setlocal
set "HERE=%~dp0"

where py >nul 2>nul
if errorlevel 1 goto try_python3
py -3 -c "import sys" >nul 2>nul
if errorlevel 1 goto try_python3
py -3 "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:try_python3
where python3 >nul 2>nul
if errorlevel 1 goto try_python
python3 -c "import sys" >nul 2>nul
if errorlevel 1 goto try_python
python3 "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:try_python
where python >nul 2>nul
if errorlevel 1 goto no_python
python -c "import sys" >nul 2>nul
if errorlevel 1 goto no_python
python "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:no_python
echo error: Python 3.8+ not found. Install Python from python.org or run audit.py with an explicit interpreter. 1>&2
exit /b 2
