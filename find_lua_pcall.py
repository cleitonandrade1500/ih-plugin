#!/usr/bin/env python3
"""Find lua_pcall by analyzing the binary systematically."""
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
    r = []
    for insn in md.disasm(code, va):
        r.append(f"  {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
    return '\n'.join(r)

# 1. Check lua_load at 0x2260cf0 (called by luaL_loadbuffer)
print("="*60)
print("lua_load candidate at 0x2260cf0")
print("(called by luaL_loadbuffer at 0x226996a)")
print("="*60)
print(disasm(0x2260cf0, 128))

# 2. Check if 0x2268480 is really lua_pcall
# Look for what calls 0x2268480 - if it's called from many places,
# it's likely a common API function like lua_pcall
print("\n" + "="*60)
print("Searching for callers of 0x2268480")
print("="*60)
count = 0
for offset in range(0, 0x3730000 - 5, 1):
    fo = va2fo(offset)
    if fo+5 > len(data): break
    if data[fo] == 0xE8:
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = offset + 5 + disp
        if target == 0x2268480:
            print(f"  Caller at VA 0x{offset:#x}")
            count += 1
            if count >= 10: break

# 3. Check lua_pcallk candidate - look for function that takes 6 args
# and tests both nargs/nresults/errfunc
# In Lua 5.2, lua_pcallk has: lua_State *L, int nargs, int nresults, int errfunc, int ctx, lua_CFunction k
# This would save rcx (4th arg) for errfunc

# 4. Also check: maybe 0x2268480 IS lua_pcall but with different parameter mapping
# In the function, r14d = esi (2nd), rdx = 3rd, r12 = rcx (4th)
# For lua_pcall(L, nargs, nresults, errfunc):
#   rdi = L, esi = nargs, rdx = nresults, rcx = errfunc
# Then r14d = nargs, test rdx = test nresults, r12 = errfunc
# This MATCHES!

# But the call to 0x225f0f0 doesn't make sense for lua_pcall when nresults==0.
# UNLESS: when nresults==0, it just means "don't care" and calls a different internal path.

# Actually, looking at the function at 0x225f0f0:
# It's called with rdi = r15 = L, esi = r14d = nargs
# It accesses [rdi+0x18] and [rdi+0x10]
# If this IS the function that gets the Lua stack frame, then 0x225f0f0 could be
# a helper that, given (L, nargs), returns the function pointer to call.
# In Lua, the function is at stack top - nargs.
# So this function returns a pointer to the function being called.

# Then after getting the function pointer, luaD_pcall would be called.
# In the nresults != 0 path:
#   call 0x2268580 (this could be luaD_pcall)

print("\n" + "="*60)
print("Function at 0x2268580 could be luaD_pcall")
print("="*60)
print(disasm(0x2268580, 160))

# 5. Also check if there's a lua_call or luaD_call function
# lua_call is: lua_pcall(L, nargs, LUA_MULTRET, 0)
print("\n" + "="*60)
print("Searching for more call targets from 0x2268580")
print("="*60)
for offset in range(0, 200, 1):
    va = 0x2268580 + offset
    fo = va2fo(va)
    if fo+5 > len(data): break
    if data[fo] == 0xE8:
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = va + 5 + disp
        print(f"  Called from 0x2268580+{offset:#x}: {target:#010x}")

# 6. Let me also check if the function at 0x2268580 has a tail call
# or jumps to another function
print("\n" + "="*60)
print("Checking if 0x2268580 uses tail calls (jmp)")  
print("="*60)
code = va2data(0x2268580, 200)
for insn in md.disasm(code, 0x2268580):
    if insn.mnemonic in ('jmp', 'ret'):
        print(f"  {insn.address:#x}: {insn.mnemonic} {insn.op_str}")

# 7. Now let me check: SLL is at 0x1cef50. 
# Let me find what calls SLL in the first 3MB of code
print("\n" + "="*60)
print("Callers of Script.LoadLibrary (0x1cef50)")
print("="*60)
count = 0
for offset in range(0, min(0x3730000, len(data) - FO) - 5, 1):
    fo = va2fo(offset)
    if data[fo] == 0xE8:
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = offset + 5 + disp
        if target == 0x1cef50:
            print(f"  Caller at VA 0x{offset:#x}")
            count += 1
            if count >= 15: break

# 8. Finally check what the first call in the "nresults != 0" path does
# (the 0x225f0f0 function)
print("\n" + "="*60)  
print("The function 0x225f0f0 called when nresults==0:")
print("(This is the fast path)") 
print("="*60)
print(disasm(0x225f0f0, 80))
