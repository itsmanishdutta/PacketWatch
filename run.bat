@echo off
echo ================================
echo   PacketWatch Launcher
echo ================================
echo.
echo Requesting administrator privileges...
echo If prompted, click "Yes" to continue.
echo.

:: Check for admin privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting admin rights...
    powershell start -verb runas '%0'
    exit
)

:: Run the packet sniffer
python main.py

pause