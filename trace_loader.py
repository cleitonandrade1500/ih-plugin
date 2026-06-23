#!/usr/bin/env python3
"""Trace the game's Lua script loading chain to find working function creation."""
import struct, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EBOOT = '/tmp/opencode/eboot.bin'
with open(EBOOT, 'rb') as f:
    data = f.read()

FO = 0x4000
md = Cs(CS_ARCH_X86, CS_MODE_64)

SEEN = set()

def follow(va, name, depth=0, max_depth=5):
    if depth > max_depth or va in SEEN:
        return
    SEEN.add(va)
    code = data[va+FO:va+FO+256]
    indent = "  " * depth
    print(f"{indent}{name} @ 0x{va:x}")
    
    uses_372cc90 = False
    calls = []
    
    for insn in md.disasm(code, va):
        if 'rip' in insn.op_str:
            m = re.search(r'rip\s*([+-])\s*(0x[0-9a-f]+)', insn.op_str)
            if m:
                offset = int(m.group(2), 16)
                sign = m.group(1)
                target = insn.address + insn.size + (offset if sign == '+' else -offset)
                if target == 0x372CC90:
                    uses_372cc90 = True
                    print(f"{indent}  -> USES BROKEN 0x372CC90 at {insn.address:#x}")
        
        if insn.mnemonic == 'call' and '0x' in insn.op_str:
            m = re.search(r'0x([0-9a-f]+)', insn.op_str)
            if m:
                target = int(m.group(1), 16)
                if 0x1000 < target < 0x4000000:
                    calls.append((target, f"call @ {insn.address:#x}"))
    
    if uses_372cc90:
        print(f"{indent}  *** BROKEN: uses 0x372CC90 ***")
    else:
        print(f"{indent}  -> OK, no 0x372CC90 ref")
    
    for tgt, desc in calls:
        follow(tgt, desc, depth+1, max_depth)

# Start from SLL's main loading functions
print("=" * 60)
print("Tracing from SLL (0x1cef50)")
print("=" * 60)
# First check if SLL itself uses 0x372CC90
code = data[0x1cef50+FO:0x1cef50+FO+200]
uses_broken = False
for insn in md.disasm(code, 0x1cef50):
    if 'rip' in insn.op_str:
        m = re.search(r'rip\s*([+-])\s*(0x[0-9a-f]+)', insn.op_str)
        if m:
            offset = int(m.group(2), 16)
            sign = m.group(1)
            target = insn.address + insn.size + (offset if sign == '+' else -offset)
            if target == 0x372CC90:
                uses_broken = True
                print(f"SLL USES 0x372CC90 at {insn.address:#x}!")

if not uses_broken:
    print("SLL does NOT use 0x372CC90 - it should work!")

# Follow the chain from 0x1d1200 and its callees
print()
print("=" * 60)
print("Tracing from 0x1d1200 (SLL's loader)")
print("=" * 60)
follow(0x1d1200, "0x1d1200", 0, 4)

print()
print("=" * 60)
print("Tracing from 0x44b50")
print("=" * 60)
SEEN.clear()
follow(0x44b50, "0x44b50", 0, 4)

print()
print("=" * 60)
print("Tracing from 0x225a920 (called from lua_load at 0x2260d2f)")
print("=" * 60)
SEEN.clear()
follow(0x225a920, "0x225a920", 0, 3)

# Also check: does 0x225f0f0 (the working function) use 0x372CC90?
print()
print("=" * 60)
print("Check 0x225f0f0 (working auxiliary)")
print("=" * 60)
code = data[0x225f0f0+FO:0x225f0f0+FO+120]
uses = False
for insn in md.disasm(code, 0x225f0f0):
    if 'rip' in insn.op_str:
        m = re.search(r'rip\s*([+-])\s*(0x[0-9a-f]+)', insn.op_str)
        if m:
            offset = int(m.group(2), 16)
            sign = m.group(1)
            target = insn.address + insn.size + (offset if sign == '+' else -offset)
            print(f"  ref 0x{target:x}")
            if target == 0x372CC90:
                uses = True
                print(f"  -> USES BROKEN 0x372CC90!")
if not uses:
    print("  OK - no 0x372CC90 ref")

# Check function at 0x225e500 (called from lua_pcall candidate)
print()
print("=" * 60)
print("Check 0x225e500 (called from lua_pcall candidate)")
print("=" * 60)
code = data[0x225e500+FO:0x225e500+FO+60]
for insn in md.disasm(code, 0x225e500):
    if 'rip' in insn.op_str:
        m = re.search(r'rip\s*([+-])\s*(0x[0-9a-f]+)', insn.op_str)
        if m:
            offset = int(m.group(2), 16)
            sign = m.group(1)
            target = insn.address + insn.size + (offset if sign == '+' else -offset)
            print(f"  ref 0x{target:x}")
            if target == 0x372CC90:
                print(f"  -> USES BROKEN 0x372CC90!")

# Now find if ANY function that creates a Lua closure/function does NOT use 0x372CC90
# Search for functions containing 'luaF_newLclosure' or 'luaF_newproto' or similar
print()
print("=" * 60)
print("Looking for luaF_newLclosure pattern (creates Lua functions)")
print("=" * 60)
# luaF_newLclosure allocates a Closure object - it would call luaM_new or similar
# Let's search for the pattern of creating a CClosure
# In the bytecode, look for the string "luaF_newLclosure" in the SYMTAB
# Or search for patterns

# Actually, let me search for ALL RIP-relative refs to 0x372CC90 to find broken functions
print()
print("=" * 60)  
print("Finding ALL functions that reference 0x372CC90")
print("=" * 60)
# Scan for RIP-relative loads from 0x372CC90
for va_4k in range(0x200000, 0x3730000, 0x1000):
    for offset in range(0, 0x1000-7):
        fo = va_4k + offset + FO
        if fo+7 > len(data): break
        # Look for REX.W + 8B/89 + ModRM with RIP-relative and disp = 0x372CC90 - (va+offset+7)
        b = data[fo]
        if b in range(0x48, 0x50):  # REX prefix
            op = data[fo+1]
            if op in (0x8B, 0x89, 0x8D, 0x87):  # MOV, LEA, XADD
                rm = data[fo+2]
                if rm & 0xC7 == 0x05:  # RIP-relative
                    disp = struct.unpack_from('<i', data, fo+3)[0]
                    target = va_4k + offset + 7 + disp
                    if target == 0x372CC90:
                        print(f"  Function references 0x372CC90 at VA 0x{va_4k+offset:#x} (file 0x{fo:x})")
                        # Check for preceding function prologue
                        print(f"    Bytes: {' '.join(f'{data[fo+j]:02x}' for j in range(7))}")
                        break  # one per 4K page is enough
