@echo off
echo === Infinite Heaven PS4 Plugin Setup (Windows) ===
echo.

REM This script requires WSL or MSYS2 with clang/llvm

echo Step 1: Install WSL (if not installed)
echo   wsl --install -d Ubuntu
echo.
echo Step 2: Clone repositories
echo   git clone https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain.git
echo   git clone https://github.com/GoldHEN/GoldHEN.git GoldHEN_SDK
echo.
echo Step 3: Build GoldHEN SDK
echo   cd GoldHEN_SDK && make
echo.
echo Step 4: Build plugin
echo   set OO_PS4_TOOLCHAIN=%%CD%%\OpenOrbis-PS4-Toolchain
echo   set GOLDHEN_SDK=%%CD%%\GoldHEN_SDK
echo   make clean all
echo.
echo Step 5: Install on PS4 via FTP
echo   Copy build\ih_loader.prx to /data/GoldHEN/plugins/
echo   Add to /data/GoldHEN/plugins.ini:
echo     [CUSA05610]
echo     /data/GoldHEN/plugins/ih_loader.prx
echo.
pause
