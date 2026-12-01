@echo off
rem StealerTrap EMERGENCY network restore (false positive, Restore shortcut missing).
rem Double-click it and confirm the Windows (UAC) prompt. See emergency-restore.ps1 for details.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0emergency-restore.ps1" -PauseAtEnd %*
