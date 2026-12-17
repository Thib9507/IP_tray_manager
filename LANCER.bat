@echo off
rem Lance IP Tray Manager (fenetre de l'application). Aucune installation requise.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0IPTrayManager.ps1"
