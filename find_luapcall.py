#!/usr/bin/env python3
"""Find lua_pcall by searching for string references and patterns."""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EBOOT = '/tmp/opencode/eboot.bin'
with open(EBOOT, 'rb') as f:
    data = f.read()

FO = 0x4000
def va2fo(va): return va + FO
def va2data(va, sz=64): return data[va2fo(va):va2fo(va)+sz]

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False

def disasm(va, n=80):
    code = va2data(va, n)
    r = []
    for insn in md.disasm(code, va):
        r.append(f"  {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
    return '\n'.join(r)

# Search for "lua_pcall" string
print("=== Searching for 'lua_pcall' string in binary ===")
pattern = b'lua_pcall'
pos = 0
while True:
    pos = data.find(pattern, pos)
    if pos == -1: break
    # Convert file offset to VA
    va = pos - FO
    print(f"  Found at file offset 0x{pos:x}, VA ~0x{va:x}")
    # Show surrounding bytes
    print(f"  Context: {data[max(0,pos-8):pos+20].hex()}")
    pos += 1

# Search for "pcall" pattern
print("\n=== Searching for 'pcall' string in binary ===")
pattern = b'pcall'
pos = 0
while True:
    pos = data.find(pattern, pos)
    if pos == -1: break
    va = pos - FO
    print(f"  Found at file offset 0x{pos:x}, VA ~0x{va:x}")
    context = data[max(0,pos-4):pos+30]
    print(f"  Context: {context[:50]}")
    pos += 1

# Now let me look at the function that calls 0x225f0f0 from 0x2268480 (nargs=0 path)
# and also at 0x2268580 (called when nargs!=0)
print("\n\n=== Function at 0x2268580 (called from 0x22684a4) ===")
print(disasm(0x2268580, 80))

# Let me also look for luaD_pcall pattern
# luaD_pcall takes: lua_State *L, StkId func, int nargs, int nresults
# It calls luaD_rawrunprotected which does a setjmp/longjmp
print("\n\n=== Looking for functions that reference both 0x225f0f0 and match lua_pcall pattern ===")

# Let me look at the function at 0x2268480 more carefully - the FULL function
print("=== FULL function at 0x2268480 (complete) ===")
print(disasm(0x2268480, 160))

# Check what 0x2268580 does - this could be luaD_pcall
print("\n\n=== FULL function at 0x2268580 ===")
print(disasm(0x2268580, 160))

# Let me search for another lua_pcall candidate:
# The pattern: push rbp; mov rbp, rsp; push many regs; test rcx; ...
# Lua 5.2 lua_pcallk does:
#   if (errfunc) { /* push error function */ }
#   status = luaD_pcall(L, func, nargs, nresults);
#   if (errfunc) { /* remove error function */ }
#   return status;
# But our function at 0x2268480 tests rdx (nargs), not rcx (errfunc)
# So maybe this ISN'T lua_pcall

# Let me look for functions that call the luaZ_buffer function at 0x2269990
# or are near 0x2269940 (luaL_loadbuffer)
print("\n\n=== Functions near luaL_loadbuffer at 0x2269940 ===")

# Check what functions are nearby  
for va in [0x2269940, 0x2269900, 0x2269800]:
    print(f"\nFunction/area at 0x{va:x}:")
    print(disasm(va, 48))

# Let me find lua_pcall by looking for a function that has
# luaD_pcall-like characteristics: uses setjmp/longjmp pattern
# Search for a function that saves rbx, r12-r15, and tests rcx for errfunc

# Actually, let me search for a different signature. In the function at 0x2268480,
# the test is on rdx (3rd arg), not rcx (4th arg). But in lua_pcall, rdx = nresults, rcx = errfunc.
# So `test rdx, rdx` tests nresults != 0. If nresults is 0, it takes a shortcut.

# Wait, maybe the parameter mapping in THIS binary is different!
# Maybe they use: lua_pcall(L, nresults, nargs, errfunc) - swapping nargs/nresults?

# Let me re-examine: if the function signature is lua_pcall(L, nargs, nresults, errfunc)
# But looking at the code:
#   r14d = esi (2nd arg)
#   test rdx, rdx (3rd arg)
#   r12 = rcx (4th arg)

# Then it tests the 3rd arg for 0. In lua_pcall, nresults can be 0 (signals "don't care").
# Testing nresults for 0 makes sense!
# So: esi = nargs? Or esi = nresults?

# If esi = nargs (2nd arg), and rdx = nresults (3rd arg):
# Then test rdx, rdx = test nresults for 0. Makes sense with LUA_MULTRET.
# And mov r14d, esi = save nargs to r14d.

# But then:
# mov rdi, r15     ; L
# mov esi, r14d    ; nargs
# call 0x2268580   ; f(L, nargs)? No, that's wrong for luaD_pcall(L, func, nargs, nresults)

# Unless the function signature is lua_pcall(L, nresults, nargs, errfunc)!
# Then:
#   r14d = nresults (2nd arg)  
#   rdx = nargs (3rd arg)
#   test rdx, rdx  → test nargs for 0
#   This doesn't make sense either

# Or maybe the function has a custom signature:
# rdi = L, esi = nresults, rdx = errfunc, rcx = unused?

# The call at 0x2268580 takes (L, nresults, errfunc)?
# Then the function at 0x2268580 might be luaD_pcall(L, func, nargs, nresults)?

# OK this is getting confusing. Let me try a completely different approach:
# Let me find ALL functions that have the "lua_pcall" or "lua_pcallk" string reference
# nearby, since the string table usually has function names near their code.

# Actually, let me search for the error message "attempt to call a %s value"
# which is in lua_pcall's error paths
print("\n\n=== Search for 'attempt to call' string ===")
patterns = [b'attempt to call', b'pcall', b'error in error handling']
for p in patterns:
    pos = data.find(p)
    if pos > 0:
        va = pos - FO
        print(f"  '{p.decode()}' at file offset 0x{pos:x}, VA ~0x{va:x}")
    else:
        print(f"  '{p.decode()}' not found")

# Let me also look at the function that calls SLL - this is likely the
# function in the Lua runtime that handles Script.LoadLibrary calls
print("\n\n=== Looking for caller of SLL ===")
# SLL is at 0x1cef50. Let me find direct callers:
for va_start in range(0, 0x3730000, 0x1000):
    for offset in range(0, 0x1000 - 5):
        fo = va2fo(va_start + offset)
        if fo+5 > len(data): break
        if data[fo] == 0xE8:  # CALL rel32
            disp = struct.unpack_from('<i', data, fo+1)[0]
            target = va_start + offset + 5 + disp
            if target == 0x1cef50:
                print(f"  SLL caller at VA {va_start+offset:#x}")
