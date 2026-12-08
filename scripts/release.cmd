@echo off
rem Runs scripts\release.ps1 (native PowerShell, no Git Bash needed) without changing the execution policy:
rem   scripts\release.cmd 0.2.0 --dry-run
rem The same arguments as release.sh / release.ps1.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0release.ps1" %*
exit /b %ERRORLEVEL%
