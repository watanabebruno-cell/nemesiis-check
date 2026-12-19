@echo off
REM Verificador NemesIIS (CVE-2026-142748)
REM Clique duas vezes, ou: Verificar-NemesIIS.bat -Servidores SRV1,SRV2
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Solicitando permissao de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verificar-NemesIIS.ps1" %*
echo.
pause
