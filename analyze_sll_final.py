#!/usr/bin/env python3
"""Final analysis of Script.LoadLibrary and related functions."""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EBOOT = '/tmp/opencode/eboot.bin'
with open(EBOOT, 'rb') as f:
    data = f.read()

FO = 0x4000
def va2fo(va): return va + FO
def va2data(va, sz=256): return data[va2fo(va):va2fo(va)+sz]

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False

def disasm(va, n=80):
    code = va2data(va, n)
    print(f"Disassembly at VA {va:#x}:")
    for insn in md.disasm(code, va):
        print(f"  {insn.address:#x}: {insn.mnemonic} {insn.op_str}")

SLL = 0x1cef50
print("="*60)
print("Script.LoadLibrary at VA 0x1cef50")
print("="*60)
disasm(SLL, 200)

# Now analyze the targets of direct calls in SLL
print("\n" + "="*60)
print("DIRECT CALL TARGETS IN SLL:")
print("="*60)
for offset in range(0, 200, 1):
    fo = va2fo(SLL + offset)
    if fo+5 > len(data): break
    if data[fo] == 0xE8:  # CALL rel32
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = SLL + offset + 5 + disp
        print(f"\n  SLL+{offset:#04x}: call {target:#010x}")

print("\n" + "="*60)
print("Function at 0x1c2880 (SLL+0x4a target)")
print("="*60)
disasm(0x1c2880, 96)

print("\n" + "="*60)
print("Function at 0x2269940 (ORIGINAL luaL_loadbuffer guess)")
print("="*60)
disasm(0x2269940, 96)

print("\n" + "="*60)
print("Function at 0x225f0f0 (SLL+0x26 target)")
print("="*60)
disasm(0x225f0f0, 96)

print("\n" + "="*60)
print("Function at 0x48290 (SLL+0x3e target)")
print("="*60)
disasm(0x48290, 96)

# Check function at 0x1d1200 (SLL+0x9e target)
print("\n" + "="*60)
print("Function at 0x1d1200 (SLL+0x9e target)")
print("="*60)
disasm(0x1d1200, 96)

# Let me also search for lua_load and lua_pcall patterns
# In Lua 5.2, lua_pcall calls luaD_pcall internally
# lua_load calls luaD_protectedparser
# Let me look for functions that reference "lua_load" string or have distinctive patterns

# Find all direct calls in SLL function and classify them
print("\n" + "="*60)
print("ALL FUNCTIONS CALLED FROM SLL (first 200 bytes):")
print("="*60)
called = set()
for offset in range(0, 200, 1):
    fo = va2fo(SLL + offset)
    if fo+5 > len(data): break
    if data[fo] == 0xE8:
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = SLL + offset + 5 + disp
        called.add(target)
        
for t in sorted(called):
    print(f"\n  callee: {t:#x}")
    disasm(t, 48)
    
print("\n" + "="*60)
print("Also checking function at 0x2268480 (lua_pcall)")
print("="*60)
disasm(0x2268480, 80)
