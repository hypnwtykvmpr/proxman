@echo off
py -3 "%~dp0scripts\start.py" %*
if errorlevel 1 pause
