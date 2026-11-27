@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-web-client.ps1" -ChangeConnection %*
pause
