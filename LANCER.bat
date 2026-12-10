@echo off
rem Lance IP Tray Manager (icone pres de l'horloge). Aucune installation requise.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0IPTrayManager.ps1"
