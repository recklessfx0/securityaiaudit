@echo off
rem Windows launcher for audit.py: finds a real Python 3.8+ and forwards all arguments.
rem Usage: security-audit\tooling\audit.cmd modules .
rem Order: py -3, python3, python on PATH, then python.org installs under %LOCALAPPDATA%\Programs\Python and
rem %ProgramFiles% (for machines where the Microsoft Store "python.exe" alias shadows a real install).
setlocal
set "HERE=%~dp0"
set "PYCHECK=import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"

where py >nul 2>nul
if errorlevel 1 goto try_python3
py -3 -c "%PYCHECK%" >nul 2>nul
if errorlevel 1 goto try_python3
py -3 "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:try_python3
where python3 >nul 2>nul
if errorlevel 1 goto try_python
python3 -c "%PYCHECK%" >nul 2>nul
if errorlevel 1 goto try_python
python3 "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:try_python
where python >nul 2>nul
if errorlevel 1 goto try_installed
python -c "%PYCHECK%" >nul 2>nul
if errorlevel 1 goto try_installed
python "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:try_installed
rem pick the newest working python.exe (by minor version) from the usual per-user and all-users install folders
set "BEST="
set "BEST_MINOR=-1"
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*" "%ProgramFiles%\Python3*") do (
    if exist "%%~D\python.exe" call :consider "%%~D\python.exe"
)
if not defined BEST goto no_python
"%BEST%" "%HERE%audit.py" %*
exit /b %ERRORLEVEL%

:consider
"%~1" -c "%PYCHECK%" >nul 2>nul
if errorlevel 1 goto :eof
set "MINOR="
for /f "delims=" %%M in ('call "%~1" -c "import sys; print(sys.version_info[1])" 2^>nul') do set "MINOR=%%M"
if not defined MINOR goto :eof
if %MINOR% GTR %BEST_MINOR% (
    set "BEST=%~1"
    set "BEST_MINOR=%MINOR%"
)
goto :eof

:no_python
echo error: Python 3.8+ not found. Install Python from python.org or run audit.py with an explicit interpreter. 1>&2
exit /b 2
