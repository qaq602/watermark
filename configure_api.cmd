@echo off
cd /d "%~dp0"
python local.py configure
if errorlevel 1 goto failed
notepad deepseek.local.json
exit /b 0
:failed
echo Configuration failed. Activate your Python environment and run: python local.py configure
pause
exit /b 1
