@echo off
rem Installs SpyCut, or updates an installed copy (its mode, whitelist and reports are kept).
rem Double-click it and confirm the Windows (UAC) prompt. For options, run install.ps1 from an elevated prompt.
setlocal
set "SPYCUT_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SPYCUT_SELF=%~f0"
set "SPYCUT_ADMIN="
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1 && set "SPYCUT_ADMIN=1"
if "%~1"=="elevated" set "SPYCUT_ADMIN=1"
if not defined SPYCUT_ADMIN "%SPYCUT_PS%" -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:SPYCUT_SELF -ArgumentList elevated -Verb RunAs } catch { Write-Host 'Not installed: administrator rights are needed.' -ForegroundColor Yellow; Start-Sleep 5 }"
if defined SPYCUT_ADMIN "%SPYCUT_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
if defined SPYCUT_ADMIN pause
