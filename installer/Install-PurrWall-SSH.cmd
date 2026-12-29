@echo off
chcp 65001 >nul
setlocal
title PurrWall SSH Installer
set "SCRIPT_URL=https://raw.githubusercontent.com/lanore1280-gif/purrwall/main/installer/purrwall-ssh.sh"
set "LOCAL_SH=%TEMP%\purrwall-ssh.sh"
echo ============================================================
echo   PurrWall - SSH installer on the router (menu 1-5, y/n)
echo   The script and package are downloaded by the router itself.
echo ============================================================
echo.
set "ROUTER_IP="
set /p "ROUTER_IP=Router IP [192.168.1.1]: "
if "%ROUTER_IP%"=="" set "ROUTER_IP=192.168.1.1"
set "ROUTER_USER="
set /p "ROUTER_USER=SSH login [root]: "
if "%ROUTER_USER%"=="" set "ROUTER_USER=root"
echo.
echo [1/3] Downloading installer script from GitHub...
curl.exe -fsSL "%SCRIPT_URL%" -o "%LOCAL_SH%"
if errorlevel 1 (
    powershell -NoProfile -Command "Invoke-WebRequest -UseBasicParsing -Uri '%SCRIPT_URL%' -OutFile '%LOCAL_SH%'"
)
if not exist "%LOCAL_SH%" (
    echo ERROR: cannot download purrwall-ssh.sh. Check internet connection.
    pause
    exit /b 1
)
echo [2/3] Uploading script to %ROUTER_USER%@%ROUTER_IP% via SSH...
echo (Enter SSH password if asked; with an SSH key no password is needed)
ssh %ROUTER_USER%@%ROUTER_IP% "cat > /tmp/purrwall-ssh.sh" < "%LOCAL_SH%"
if errorlevel 1 (
    echo ERROR: SSH connection failed. Check IP, SSH access and password/key.
    pause
    exit /b 1
)
echo [3/3] Starting menu on the router...
ssh -t %ROUTER_USER%@%ROUTER_IP% "sh /tmp/purrwall-ssh.sh; rc=$?; rm -f /tmp/purrwall-ssh.sh; exit $rc"
set "RC=%errorlevel%"
del /q "%LOCAL_SH%" >/dev/null 2>&1
echo.
echo Installer exited with code %RC%.
pause
