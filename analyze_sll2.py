#!/usr/bin/env python3
"""Analyze Script.LoadLibrary from eboot.bin to find all internal calls."""
import struct, binascii

EBOOT = "/tmp/opencode/eboot.bin"

with open(EBOOT, "rb") as f:
    data = f.read()

# From readelf: we need to figure out the mapping.
# Let's find the ELF headers to compute file offsets from VA.
# The eboot.bin is a PS4 ELF (SELF).
# We need LOAD segment info.
import subprocess
r = subprocess.run(["readelf", "-l", EBOOT], capture_output=True, text=True)
print("=== ELF Program Headers ===")
print(r.stdout)
print(r.stderr[:500] if r.stderr else "")
