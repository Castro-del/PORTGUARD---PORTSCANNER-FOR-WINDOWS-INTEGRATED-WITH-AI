@echo off
echo Starting PortGuard...
echo.
echo Make sure Python is installed and requirements are met
echo.

cd /d "%~dp0"

echo Installing requirements...
pip install -r portguard_requirements.txt

echo.
echo Starting PortGuard server...
echo Access the dashboard at: http://localhost:5000
echo Press Ctrl+C to stop
echo.

python portguard_main.py
pause
