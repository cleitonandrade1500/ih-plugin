#!/bin/bash
# Setup script for Infinite Heaven PS4 Plugin
# Downloads toolchain and SDK automatically

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== Infinite Heaven PS4 Plugin Setup ==="
echo ""

# Install system dependencies
echo "[1/4] Installing system dependencies..."
if command -v apt-get &>/dev/null; then
    sudo apt-get update
    sudo apt-get install -y clang lld llvm make curl git
elif command -v brew &>/dev/null; then
    brew install llvm make curl git
elif command -v dnf &>/dev/null; then
    sudo dnf install -y clang lld llvm make curl git
else
    echo "Warning: Please install clang, lld, make, git manually"
fi

# Download toolchain
echo ""
echo "[2/4] Downloading OpenOrbis PS4 Toolchain..."
if [ ! -d "$SCRIPT_DIR/OpenOrbis-PS4-Toolchain" ]; then
    git clone --depth=1 https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain.git
else
    echo "Already exists, skipping..."
fi

# Download GoldHEN SDK
echo ""
echo "[3/4] Downloading GoldHEN SDK..."
if [ ! -d "$SCRIPT_DIR/GoldHEN_SDK" ]; then
    git clone --depth=1 https://github.com/GoldHEN/GoldHEN.git GoldHEN_SDK
    cd GoldHEN_SDK
    make -j$(nproc) 2>/dev/null || echo "Note: GoldHEN SDK build may have warnings but should still work"
    cd "$SCRIPT_DIR"
else
    echo "Already exists, skipping..."
fi

# Build plugin
echo ""
echo "[4/4] Building plugin..."
export OO_PS4_TOOLCHAIN="$SCRIPT_DIR/OpenOrbis-PS4-Toolchain"
export GOLDHEN_SDK="$SCRIPT_DIR/GoldHEN_SDK"
make clean all

echo ""
echo "=== Build Complete ==="
echo "Plugin: $SCRIPT_DIR/build/ih_loader.prx"
echo ""
echo "To install:"
echo "1. FTP to PS4 (192.168.15.56:2121)"
echo "2. Upload build/ih_loader.prx to /data/GoldHEN/plugins/"
echo "3. Add to /data/GoldHEN/plugins.ini:"
echo "   [CUSA05610]"
echo "   /data/GoldHEN/plugins/ih_loader.prx"
echo "4. Restart PS4 or reload plugins"
