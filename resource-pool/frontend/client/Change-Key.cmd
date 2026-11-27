@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-web-client.ps1" -ChangeIdentity %*
set "change_key_status=%ERRORLEVEL%"
pause
exit /b %change_key_status%
