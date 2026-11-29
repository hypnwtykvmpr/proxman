@echo off
setlocal DisableDelayedExpansion
if defined PROXMAN_PYTHON goto selected_python
py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if errorlevel 1 goto path_python
py -3 "%~dp0scripts\setup.py" %*
exit /b %errorlevel%

:path_python
python -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if errorlevel 1 (
    >&2 echo Proxman setup requires Python 3.11 or later.
    exit /b 1
)
python "%~dp0scripts\setup.py" %*
exit /b %errorlevel%

:selected_python
"%PROXMAN_PYTHON%" "%~dp0scripts\setup.py" %*
exit /b %errorlevel%
