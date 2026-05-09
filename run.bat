@echo off
echo ========================================
echo   Big Data Security - HITK CSBS
echo   Setup Script
echo ========================================
echo.
echo Installing dependencies...
pip install -r requirements.txt
echo.
echo Starting application...
python app.py
pause
