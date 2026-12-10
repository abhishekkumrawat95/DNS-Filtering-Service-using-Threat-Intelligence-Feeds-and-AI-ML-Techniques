```bat
@echo off
title DNS Filtering Service
cd /d "%~dp0"

echo ==========================================
echo   DNS Filtering Service
echo ==========================================
echo.
echo Starting dashboard and DNS resolver...
echo Dashboard: http://127.0.0.1:8080
echo DNS server: 127.0.0.1:5354
echo.
echo Keep this window open while using the app.
echo Press Ctrl+C to stop the service.
echo ==========================================
echo.

python service.py --mode all --dns-host 127.0.0.1 --dns-port 5354 --web-host 127.0.0.1 --web-port 8080

echo.
echo The service has stopped or exited.
echo Check the messages above if an error occurred.
pause
```
