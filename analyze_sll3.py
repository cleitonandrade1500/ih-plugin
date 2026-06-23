#!/usr/bin/env python3
"""Analyze Script.LoadLibrary from eboot.bin to find all internal calls."""
import struct, sys

EBOOT = "/tmp/opencode/eboot.bin"

with open(EBOOT, "rb") as f:
    data = f.read()

# Both LOAD segments: file_offset = VA + 0x4000
FO = 0x4000

def va_to_fo(va):
    return va + FO

def read_8(va):
    fo = va_to_fo(va)
    if fo + 8 > len(data):
        return None
    return struct.unpack_from('<Q', data, fo)[0]

def read_4(va):
    fo = va_to_fo(va)
    if fo + 4 > len(data):
        return None
    return struct.unpack_from('<I', data, fo)[0]

SLL_VA = 0x1cef50

# Dump raw bytes at SLL
raw_fo = va_to_fo(SLL_VA)
print(f"File offset for SLL (VA 0x{SLL_VA:x}): 0x{raw_fo:x}")
print(f"Raw bytes at SLL:")
for i in range(0, 80, 16):
    chunk = data[raw_fo+i:raw_fo+i+16]
    hex_str = ' '.join(f'{b:02x}' for b in chunk)
    print(f"  +{i:#04x}: {hex_str}")

# Simple instruction parser for the first 80 bytes
pos = SLL_VA
end = SLL_VA + 80

def print_instr(va, size, text):
    fo = va_to_fo(va)
    raw = data[fo:fo+size]
    hex_str = ' '.join(f'{b:02x}' for b in raw)
    print(f"  {va:#010x} ({va - SLL_VA:3d}): {hex_str:<30s} {text}")

rireg = ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"]

while pos < end:
    fo = va_to_fo(pos)
    b = data[fo]
    
    # CALL rel32
    if b == 0xE8 and fo + 4 < len(data):
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = pos + 5 + disp
        print_instr(pos, 5, f"call {target:#010x}")
        pos += 5
        continue
    
    # JMP rel32
    if b == 0xE9 and fo + 5 < len(data):
        disp = struct.unpack_from('<i', data, fo+1)[0]
        target = pos + 5 + disp
        print_instr(pos, 5, f"jmp {target:#010x}")
        pos += 5
        continue
    
    # RET
    if b == 0xC3:
        print_instr(pos, 1, "ret")
        pos += 1
        continue
    
    # PUSH/POP
    if 0x50 <= b <= 0x57:
        reg = b - 0x50
        print_instr(pos, 1, f"push {rireg[reg]}")
        pos += 1
        continue
    if 0x58 <= b <= 0x5F:
        reg = b - 0x58
        print_instr(pos, 1, f"pop {rireg[reg]}")
        pos += 1
        continue
    
    # REX.W prefix
    if 0x48 <= b <= 0x4F:
        rex = b
        w = (rex >> 3) & 1  # should be 1 for 64-bit
        r = (rex >> 2) & 1  # extends reg field
        x = (rex >> 1) & 1  # extends index field
        b_ext = rex & 1     # extends rm field
        
        if fo + 1 >= len(data):
            print_instr(pos, 1, f"REX.{rex-0x40:x} ... (truncated)")
            pos += 1
            continue
        
        b2 = data[fo+1]
        
        # MOV r64, r/m64 (8B)
        if b2 == 0x8B and fo + 2 < len(data):
            rm = data[fo+2]
            reg_idx = ((rex & 4) << 1) | ((rm >> 3) & 7)
            mod = rm >> 6
            rm_val = rm & 7
            
            if mod == 0 and rm_val == 5:  # RIP-relative
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target_va = pos + 7 + disp
                ptr_val = read_8(target_va)
                if ptr_val:
                    print_instr(pos, 7, f"mov {rireg[reg_idx]}, [0x{target_va:x}] (val=0x{ptr_val:x})")
                else:
                    print_instr(pos, 7, f"mov {rireg[reg_idx]}, [0x{target_va:x}]")
                pos += 7
                continue
            elif mod == 0 and rm_val == 4: # SIB
                # need to read SIB byte
                if fo + 3 < len(data):
                    sib = data[fo+3]
                    scale = 1 << (sib >> 6)
                    index = (sib >> 3) & 7
                    base = sib & 7
                    if base == 5:  # no base, just index*scale + disp32
                        disp = struct.unpack_from('<i', data, fo+4)[0]
                        print_instr(pos, 8, f"mov {rireg[reg_idx]}, [{rireg[index]}*{scale}+0x{disp:x}]")
                        pos += 8
                    else:
                        print_instr(pos, 4, f"mov {rireg[reg_idx]}, [{rireg[base]}+{rireg[index]}*{scale}]")
                        pos += 4
                    continue
            elif mod == 1 and rm_val == 4: # SIB + disp8
                if fo + 3 < len(data):
                    sib = data[fo+3]
                    disp = struct.unpack_from('<b', data, fo+4)[0] if fo+4 < len(data) else 0
                    scale = 1 << (sib >> 6)
                    index = (sib >> 3) & 7
                    base = sib & 7
                    print_instr(pos, 5, f"mov {rireg[reg_idx]}, [{rireg[base]}+{rireg[index]}*{scale}+0x{disp:x}]")
                    pos += 5
                    continue
            else:
                # register or other modes
                pos += 3
                continue
        
        # LEA r64, [r/m64] (8D)
        if b2 == 0x8D and fo + 2 < len(data):
            rm = data[fo+2]
            reg_idx = ((rex & 4) << 1) | ((rm >> 3) & 7)
            if (rm & 0xC7) == 0x05:  # RIP-relative
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target = pos + 7 + disp
                print_instr(pos, 7, f"lea {rireg[reg_idx]}, [0x{target:x}]")
                pos += 7
                continue
            else:
                # non-RIP lea
                pos += 3
                continue
        
        # MOV [r/m64], imm32: C7 00-FF xx xx xx xx
        if b2 == 0xC7 and fo + 2 < len(data):
            rm = data[fo+2]
            if (rm & 0xC7) == 0x05:  # RIP-relative
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target = pos + 7 + disp
                imm = struct.unpack_from('<i', data, fo+7)[0]
                print_instr(pos, 11, f"mov [0x{target:x}], 0x{imm:x}")
                pos += 11
                continue
            pos += 3
            continue
        
        # SUB/ADD/CMP r/m64, imm32: 81 /0-/7
        if b2 == 0x81 and fo + 2 < len(data):
            rm = data[fo+2]
            reg = (rm >> 3) & 7
            op_names = ["add","or","adc","sbb","and","sub","xor","cmp"]
            op_name = op_names[reg]
            if (rm & 0xC7) == 0x05:  # RIP-relative
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target = pos + 7 + disp
                imm = struct.unpack_from('<i', data, fo+7)[0]
                print_instr(pos, 11, f"{op_name} [0x{target:x}], 0x{imm:x}")
                pos += 11
                continue
            elif (rm & 0xC0) == 0xC0:  # register
                reg2 = rm & 7
                imm = struct.unpack_from('<i', data, fo+3)[0]
                print_instr(pos, 7, f"{op_name} {rireg[reg2]}, 0x{imm:x}")
                pos += 7
                continue
            pos += 3
            continue
        
        # SUB/ADD/CMP r/m64, imm8: 83 /0-/7
        if b2 == 0x83 and fo + 2 < len(data):
            rm = data[fo+2]
            reg = (rm >> 3) & 7
            op_names = ["add","or","adc","sbb","and","sub","xor","cmp"]
            op_name = op_names[reg]
            if (rm & 0xC0) == 0xC0:  # register
                reg2 = rm & 7
                imm = struct.unpack_from('<b', data, fo+3)[0]
                print_instr(pos, 4, f"{op_name} {rireg[reg2]}, {imm}")
                pos += 4
                continue
            pos += 3
            continue
        
        # MOV [r/m64], r64: 89 /r
        if b2 == 0x89 and fo + 2 < len(data):
            rm = data[fo+2]
            reg_idx = ((rex & 4) << 1) | ((rm >> 3) & 7)
            if (rm & 0xC7) == 0x05:  # RIP-relative
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target = pos + 7 + disp
                print_instr(pos, 7, f"mov [0x{target:x}], {rireg[reg_idx]}")
                pos += 7
                continue
            pos += 3
            continue
        
        # MOV r/m64, imm64: B8-BF + REX.W
        if 0xB8 <= b2 <= 0xBF and fo + 9 < len(data):
            reg = b2 - 0xB8
            imm = struct.unpack_from('<Q', data, fo+2)[0]
            print_instr(pos, 10, f"mov {rireg[reg]}, 0x{imm:x}")
            pos += 10
            continue
        
        # CMPXCHG
        if b2 == 0xB1 and fo + 2 < len(data):
            # CMPXCHG with RIP-rel
            rm = data[fo+2]
            if (rm & 0xC7) == 0x05:
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target = pos + 7 + disp
                print_instr(pos, 7, f"cmpxchg [0x{target:x}], r??")
                pos += 7
                continue
            pos += 3
            continue
        
        # TEST r/m64, r64: 85 /r 
        if b2 == 0x85 and fo + 2 < len(data):
            rm = data[fo+2]
            if (rm & 0xC7) == 0x05:
                disp = struct.unpack_from('<i', data, fo+3)[0]
                target = pos + 7 + disp
                print_instr(pos, 7, f"test [0x{target:x}], r??")
                pos += 7
                continue
            pos += 3
            continue
        
        # XOR r/m64, r64: 31 /r
        if b2 == 0x31 and fo + 2 < len(data):
            print_instr(pos, 3, "xor ...")
            pos += 3
            continue
        
        # MOV r64, r/m64 from [base+disp8]: 8B 4x xx
        if b2 == 0x8B and fo + 2 < len(data):
            rm = data[fo+2]
            mod = rm >> 6
            rm_val = rm & 7
            reg_idx = ((rex & 4) << 1) | ((rm >> 3) & 7)
            if mod == 1 and rm_val != 4 and rm_val != 5:
                disp = struct.unpack_from('<b', data, fo+3)[0]
                print_instr(pos, 4, f"mov {rireg[reg_idx]}, [{rireg[rm_val]}+0x{disp:x}]")
                pos += 4
                continue
            if mod == 2 and rm_val != 4 and rm_val != 5:
                disp = struct.unpack_from('<i', data, fo+3)[0]
                print_instr(pos, 7, f"mov {rireg[reg_idx]}, [{rireg[rm_val]}+0x{disp:x}]")
                pos += 7
                continue
            pos += 3
            continue
        
        # Default: skip 2 bytes
        print_instr(pos, 2, f"REX.W {b2:02x} ...")
        pos += 2
        continue
    
    # No REX prefix - check for FF-prefixed (CALL/JMP groups)
    if b == 0xFF and fo + 1 < len(data):
        rm = data[fo+1]
        reg = (rm >> 3) & 7
        mod = rm >> 6
        rm_val = rm & 7
        
        if reg == 2:  # CALL group
            if mod == 0 and rm_val == 5:  # CALL [rip+disp32]
                disp = struct.unpack_from('<i', data, fo+2)[0]
                ptr_va = pos + 6 + disp
                ptr_val = read_8(ptr_va)
                print_instr(pos, 6, f"call [0x{ptr_va:x}] (-> 0x{ptr_val:x})" if ptr_val else f"call [0x{ptr_va:x}]")
                pos += 6
                continue
            elif (mod == 3) or (mod == 0 and rm_val != 5):  # CALL r64
                # CALL r64: FF Dx
                reg_idx = rm_val
                print_instr(pos, 2, f"call {rireg[reg_idx]}")
                pos += 2
                continue
            else:
                print_instr(pos, 2, f"call [complex] {rm:02x}")
                pos += 2
                continue
        
        elif reg == 4:  # JMP group
            if mod == 0 and rm_val == 5:  # JMP [rip+disp32]
                disp = struct.unpack_from('<i', data, fo+2)[0]
                ptr_va = pos + 6 + disp
                ptr_val = read_8(ptr_va)
                print_instr(pos, 6, f"jmp [0x{ptr_va:x}] (-> 0x{ptr_val:x})" if ptr_val else f"jmp [0x{ptr_va:x}]")
                pos += 6
                continue
            elif mod == 3:
                print_instr(pos, 2, f"jmp {rireg[rm_val]}")
                pos += 2
                continue
            else:
                pos += 2
                continue
        
        else:
            print_instr(pos, 2, f"FF /{reg} ...")
            pos += 2
            continue
        
        continue
    
    # Jcc rel32 (0F 8x xx xx xx xx)
    if b == 0x0F and fo + 1 < len(data):
        b2 = data[fo+1]
        if 0x80 <= b2 <= 0x8F and fo + 5 < len(data):
            disp = struct.unpack_from('<i', data, fo+2)[0]
            target = pos + 6 + disp
            jcc_names = ["jo","jno","jb","jnb","jz","jnz","jbe","ja","js","jns","jp","jnp","jl","jnl","jle","jg"]
            name = jcc_names[b2 - 0x80]
            print_instr(pos, 6, f"{name} {target:#010x}")
            pos += 6
            continue
        # 0F B3 (BTR) or other
        print_instr(pos, 2, f"0F {b2:02x} ...")
        pos += 2
        continue
    
    # MOV r/m64, imm32 (no REX): C7 
    if b == 0xC7 and fo + 2 < len(data):
        rm = data[fo+1]
        if fo + 6 < len(data):
            imm = struct.unpack_from('<i', data, fo+2)[0]
            print_instr(pos, 6, f"mov [r64], 0x{imm:x}")
        else:
            print_instr(pos, 2, "C7 ...")
        pos += 6 if fo + 6 < len(data) else 2
        continue
    
    # 3-byte NOP: 0F 1F 00
    if b == 0x0F and fo + 2 < len(data) and data[fo+1] == 0x1F and data[fo+2] == 0x00:
        print_instr(pos, 3, "nop")
        pos += 3
        continue
    
    # INT3
    if b == 0xCC:
        print_instr(pos, 1, "int3")
        pos += 1
        continue
    
    # NOP
    if b == 0x90:
        print_instr(pos, 1, "nop")
        pos += 1
        continue
    
    # ADD/SUB/CMP r/m64, r64 (01, 29, 39, etc.)
    if b in (0x01, 0x29, 0x39, 0x09, 0x19) and fo + 2 < len(data):
        rm = data[fo+1]
        reg = (rm >> 3) & 7
        ops = {0x01: "add", 0x29: "sub", 0x39: "cmp", 0x09: "or", 0x19: "sbb"}
        opname = ops[b]
        # register mode
        if rm & 0xC0 == 0xC0:
            reg2 = rm & 7
            print_instr(pos, 2, f"{opname} {rireg[reg2]}, {rireg[reg]}")
            pos += 2
            continue
        # RIP-relative mode would need REX.W + 89/8B
        pos += 2
        continue
    
    # MOVZX: 0F B6 etc
    if b == 0x0F and fo + 2 < len(data):
        b2 = data[fo+1]
        if b2 == 0xB6 and fo + 3 < len(data):
            rm = data[fo+2]
            reg = (rm >> 3) & 7
            if rm & 0xC0 == 0xC0:
                reg2 = rm & 7
                print_instr(pos, 3, f"movzx {rireg[reg]}, byte [{rireg[reg2]}]")
                pos += 3
                continue
        pos += 2
        continue
    
    # MOVSXD: 63 /r
    if b == 0x63 and fo + 2 < len(data):
        rm = data[fo+1]
        if rm & 0xC0 == 0xC0:
            reg = (rm >> 3) & 7
            reg2 = rm & 7
            print_instr(pos, 2, f"movsxd {rireg[reg]}, {rireg[reg2]}")
            pos += 2
            continue
        pos += 2
        continue
    
    # MOV r/m8, imm8: C6
    if b == 0xC6 and fo + 2 < len(data):
        pos += 3
        continue
    
    # Unknown: skip 1
    print_instr(pos, 1, f"db {b:02x}")
    pos += 1

# Now look at interesting function pointers in data section
# SLL+0x0d loads r15 from [rip+0x0355dd2c] = SLL_VA+0x0d+7+0x355dd2c = 
print("\n=== Key data references in SLL ===")

# Compute the data section addresses from the instruction at +0x0d
# mov r15, [rip+0x0355dd2c]
# Instruction at SLL_VA+0xd = 0x1cef5d, size 7, next = 0x1cef64
# target = 0x1cef64 + 0x0355dd2c = 0x374CC90
mov15_target = SLL_VA + 0x0d + 7 + 0x355dd2c
print(f"SLL+0x0d mov r15 target: 0x{mov15_target:x}")
val15 = read_8(mov15_target)
print(f"  Value: 0x{val15:016x}")

# The call at SLL+0x1f: call [rip+0x0355dd24]
# Instruction at SLL_VA+0x1f = 0x1cef6f, size 6, next = 0x1cef75
# target = 0x1cef75 + 0x355dd24 = 0x374CC99
call_target = SLL_VA + 0x1f + 6 + 0x355dd24
print(f"SLL+0x1f call [rip+0x355dd24] -> pointer at 0x{call_target:x}")
val_call = read_8(call_target)
print(f"  Value: 0x{val_call:016x}")

# Also check if there's a different data reference pattern
# Let me look more carefully at +0x14: mov rdi, rsi; lea rdx, [rsp+0x28]; mov rcx, r15; call [...]
# r15 = pointer loaded from data, rcx = arg3 = r15, rsi = arg2 = pointer to path string, rdi = lua_State*

# Wait, the calling convention is: rdi=lua_State, rsi=buffer, rdx=size, rcx=name
# So: rsi = path string (already in rsi from C call), rdi = L (already from C call), rdx = strlen result addr?
# Actually, SLL's C signature is: int Script.LoadLibrary(lua_State *L, const char *path)
# Wait, it might be: int Script.LoadLibrary(const char *path) or int Script.LoadLibrary(lua_State *L)

# Actually from the earlier code, hook calls sll_hook(void *L), passes L as sole arg
# So SLL is: int Script.LoadLibrary(lua_State *L)
# With swing detour, we don't modify args; L is passed in rdi.

# Let me look at ALL the CALL instructions to understand what functions SLL calls
print("\n=== All calls in SLL first 80 bytes ===")
# Let's also look at the LEA at SLL+0x17 and trace where the function ptr comes from
print("\nTracing function call chain:")
# LEA at +0x17: lea rdx, [rsp+0x28] -> rdx = &some_stack_var (for strlen result?)
# Or: rdi = L, rsi = path (same as SLL arg), rdx = strlen result ptr, rcx = r15 (some pointer)
# CALL [rip+0x355dd24] -> indirect call

# Let's also check if 0x374CC99 points to a valid address
print(f"\nData section dump near {hex(mov15_target)}:")
for off in range(-16, 24, 8):
    addr = mov15_target + off
    val = read_8(addr)
    print(f"  0x{addr:x}: 0x{val:016x}")

# Check what r15 points to. In Lua 5.2, luaL_loadbuffer calls lua_load.
# The function pointer loaded into r15 might be the actual function to call.
# Looking at SLL, r15 is loaded and then used as rcx arg, so it's likely
# a function context or a string.

# Let me check what the call target value is
if val_call and val_call > 0x1000000:
    print(f"\nCall target value 0x{val_call:x} analysis:")
    # Check if this is within the binary
    if val_call < 0x40000000:
        bytes_at_target = data[va_to_fo(val_call):va_to_fo(val_call)+20] if va_to_fo(val_call)+20 <= len(data) else b""
        print(f"  Bytes at target: {bytes_at_target.hex()}")
    
# Let me also dump the full function at the call target if valid
# But first, let me look at what SLL returns (Lua function).
# SLL loads a Lua script, compiles it to a Lua function, and returns it.
# The function is left on the Lua stack.

# Actually, looking more carefully at the function:
# At +0x0d: mov r15, [0x374CC90]  -> loads some static data (maybe a reader function, or the lua_State's globals)
# At +0x14: mov rdi, rsi           -> rdi = 2nd arg (path string? or L?)
# Wait, SLL is called by Lua, which calls it as a C function.
# Lua C functions receive: lua_State *L in rdi
# The Lua stack has: [self, path_string]

# So at SLL entry: rdi = L
# At +0x14: mov rdi, rsi  -> rdi = rsi (2nd C argument? But Lua C functions only have 1 arg: L)
# Actually, Lua C function signature is: int func(lua_State *L)
# So rsi at entry is undefined. 

# Unless SLL is NOT a Lua C function but a regular C function called from Lua glue code.
# The Lua glue would set up: rdi = L, rsi = path from Lua stack

# Hmm, looking at swing detour: sll_hook receives (void *L) as sole arg
# It calls: ((sll_t)g_sll_addr)(L)
# sll_t is typedef int (*sll_t)(void *);
# So we call SLL with L as the only argument in rdi.

# But in the SLL code, +0x14 does "mov rdi, rsi" - this moves rsi into rdi.
# If rsi is undefined (only 1 arg passed), this would set rdi to garbage.
# Unless the calling convention has L in rdi and rsi has something else.

# Wait, maybe I'm wrong about sll_t. Let me re-check.
# In main.c line 148: typedef int (*sll_t)(void *);
# This means we call SLL expecting it to take 1 argument (a void pointer).
# In x86-64 calling convention, the first arg goes in rdi.
# So at entry to SLL (called by our swing detour): rdi = L

# But at +0x14 inside SLL: mov rdi, rsi
# rsi could be any value since it's not set by our call.
# Actually, in the System V AMD64 ABI, the caller doesn't have to set rsi.
# At the entry to a function, rdi is the first argument, rsi is undefined.

# So setting rdi = rsi would clobber the L argument! This seems wrong.
# Unless SLL is actually: int Script.LoadLibrary(const char *path) and we're passing it wrong

# Or maybe I'm misreading the instruction. Let me check the bytes again.
# +0x14: 48 89 f7
# 48 = REX.W
# 89 = MOV r/m64, r64
# f7 = ModRM: mod=11 (register), reg=110 (rsi), rm=111 (rdi)
# So: MOV rdi, rsi

# If we call SLL with only 1 arg (L in rdi), then rsi is whatever the caller had.
# This would set rdi to garbage.

# UNLESS: The original call from Lua to SLL passes 2 args in registers:
# rdi = L, rsi = path (2nd C arg?)
# But Lua C functions only have 1 arg (L). The other args are on the Lua stack.

# Actually, maybe the Lua runtime passes more than just L in registers.
# In LuaJIT or modified Lua interpreters, the Lua C function might receive:
# rdi = L, rsi = nargs
# But that's LuaJIT-specific.

# OR, maybe SLL is actually called as a regular C function from within the Lua runtime,
# NOT as a Lua C function directly. In that case:
# rdi = L, rsi = path

# This makes more sense. SLL takes (lua_State *L, const char *path).
# Our hook only passes 1 arg, so rsi is undefined in our call.
# But the swing detour just calls the function with whatever args we passed.
# So in the hook: when we call SLL(L), we only set rdi. rsi is whatever.
# The swing detour restores bytes and calls SLL(L), which sees garbage in rsi!

# THIS IS THE BUG IN THE SWING DETOUR!
# We're passing the wrong function signature. sll_t should be:
# typedef int (*sll_t)(void *L, const char *path);
# And we need to capture the path at the Lua stack level.

# Actually wait. Let me re-examine. When the original game calls SLL via the Lua runtime:
# The Lua runtime calls lua_CFunction: int func(lua_State *L)
# Only 1 C argument is passed (L in rdi).
# The path is on the Lua stack (at index 1, or wherever the script path is).

# So inside SLL, the first thing it does is extract the path from the Lua stack.
# It calls luaL_checkstring(L, 1) or similar to get the path.
# The result of luaL_checkstring is returned in rax.

# So looking at the first few instructions:
# +0x00: push r14; push rsi; push rbx; sub rsp, 0x78
# These save callee-saved registers (r14, rbx) and also rsi (although rsi is not callee-saved).
# The sub rsp, 0x78 allocates stack space for locals.

# At entry: rdi = L
# After push rsi: rsi is saved on stack (so rsi must have something important!)

# Actually, wait. Let me re-examine the "push rsi" instruction.
# PUSH rsi is encoded as 0x56 (56 = PUSH rsi, or actually PUSH r14 is 41 56).
# The correct sequence: 
# At +0: 41 56 = push r14
# At +2: 56 = push rsi  (saves rsi on stack)
# At +3: 53 = push rbx

# So the function saves r14, rsi, rbx as callee-saved registers.
# rsi would need to have a meaningful value at function entry.
# Since the Lua runtime only passes L in rdi, rsi is undefined.
# Unless the Lua runtime passes MORE than just the L.

# Actually, in the Lua 5.2 internal calling convention, when the interpreter
# calls a C function, it might set up both rdi and rsi:
# rdi = L, rsi = number of arguments on stack
# This is how LuaJIT does it, and Lua 5.2 might also do this.

# Let me check: In Lua 5.2's ldo.c, when calling a C function:
#   f = luaD_precall(L, func, nresults);
#   ...
#   f->func.result = (*func)(L);
# Only L is passed.

# But maybe the Fox Engine modified this to pass more?
# Looking at the SLL code, it saves rsi, so rsi must have a value.
# The most likely explanation: the game's SLL takes (lua_State *L, const char *name) as a regular C function.

# Let me search for how SLL is called in the game.
# Let me look for references to SLL in the binary.

# Or let me think differently: at the Lua level, SLL is called as:
# Script.LoadLibrary("path")
# The Lua runtime pushes "path" on the stack and calls the C function.
# The C function signature is: int Script.LoadLibrary(lua_State *L)
# It uses lua_tostring(L, 1) to get the path.

# Inside SLL, after getting the path, it needs to:
# 1. Open the file
# 2. Read the contents
# 3. Load it as a Lua chunk (luaL_loadbuffer)
# 4. Return the function

# So SLL does NOT take the path as a C argument - it gets it from the Lua stack.

# The "push rsi" at +2 saves rsi, but rsi is caller-saved in SysV ABI.
# This is unusual. In Windows x64, rsi is callee-saved. In SysV ABI, rsi is caller-saved.
# Orbis (PS4) uses the SysV ABI.

# Maybe I'm wrong about the calling convention. PS4 actually uses the "Microsoft x64" ABI or a variant.
# In MS x64: rdi, rsi are NOT caller-saved. rdi and rsi are callee-saved.
# Wait no. In MS x64 ABI:
# - rdi, rsi are callee-saved
# - rcx, rdx, r8, r9 = first 4 integer args
# - Caller-saved: rax, rcx, rdx, r8-r11

# In SysV AMD64:
# - rdi, rsi, rdx, rcx, r8, r9 = first 6 integer args
# - rdi, rsi, rdx, rcx, r8, r9, r10, r11 = caller-saved
# - rbx, r12-r15, rbp, rsp = callee-saved

# Hmm, if PS4 uses SysV, then rsi is caller-saved and would NOT need to be saved by the callee.
# So saving rsi with "push rsi" would be unusual.

# Unless: the function saves rsi because it wants to use rsi internally and needs to restore it.
# But since rsi is caller-saved, the caller doesn't expect it to be preserved.

# Actually, in some PS4 code, I've seen the convention that r12-r15 are the ones saved.
# Let me look at this more carefully.

# The function starts with: push r14, push rsi, push rbx
# It could be that the compiler saves ALL registers it modifies, even caller-saved ones.
# Or this could be using a different ABI.

# Regardless, the key issue is: when our swing detour calls SLL(L), we pass only one arg.
# If SLL expects to get the path from the Lua stack (via lua_tostring), then our call should work.
# The issue would be if SLL also needs the path in rsi.

# Actually, let me look at what happens right after the prologue:
# The MOV at +0x0d: mov r15, [0x374CC90]  -> loads a pointer
# The MOV at +0x14: mov rdi, rsi  -> THIS CLUBBERS rdi (L) with rsi!
# Then LEA rdx, [rsp+0x28]
# Then MOV rcx, r15
# Then CALL [0x374CC99]

# After this call, rdi has been clobbered with rsi.
# So the function must NOT need rdi (L) after this point, OR rsi also contains L.

# What if: rdi = L, rsi = L (both contain the Lua state)?
# That would be function: f(L) called with rdi = L and rsi also = L (via some internal convention).

# Or: when Lua calls a C function, it might set up:
# rdi = L (always)
# rsi = the call's first argument on the stack (the path string pointer, extracted by the glue code)

# Actually let me think about this differently. Looking at the FUNCTIONALITY of SLL:
# SLL takes a Lua state L and a path on the Lua stack.
# It loads the file at that path and returns the compiled function.

# The first call inside SLL is likely to something that extracts the path from the Lua stack.
# It might be: luaL_checklstring(L, 1, &len) or lua_tolstring(L, 1, &len)
# These return a const char * in rax.

# Then rdx = &len (the address of a local variable to store the string length)
# Then rsi / rcx = the path string
# Then some function is called to open/read the file.

# Hmm, let me look at the instructions AFTER the first call to understand the flow better.

# OK this analysis is getting complex. Let me look at the bigger picture:
# The swing detour currently works for non-IH calls. That means calling SLL with 1 arg works.
# The issue is specifically with the IH trigger function crashing.

# So the swing detour IS correct. The issue is with finding the correct luaL_loadbuffer address.

# Let me check: maybe luaL_loadbuffer is NOT at 0x2269940.
# Let me search the binary for the bytes that match luaL_loadbuffer.

# In Lua 5.2, luaL_loadbuffer is:
# LUALIB_API int luaL_loadbuffer (lua_State *L, const char *buff, size_t sz, const char *name) {
#   return lua_load(L, luaZ_buffer, buff, name);
# }

# The function just calls lua_load, so it's a very simple wrapper.
# With optimization, it might be inlined. But if there's a standalone function, it would be:
# push rbp; mov rbp, rsp; ...; call lua_load; pop rbp; ret
# Or with tail call optimization: jmp lua_load

# The "55 48 89 e5" signature = "push rbp; mov rbp, rsp" is the function prologue for many functions.
# For a tiny wrapper like luaL_loadbuffer, the optimized version might be:
# push rbp; mov rbp, rsp; mov ???; call lua_load; leave; ret

# But luaL_loadbuffer in some implementations might be more complex, with argument reordering.
# In Lua 5.1:
# LUALIB_API int luaL_loadbuffer (lua_State *L, const char *buff, size_t sz, const char *name) {
#   return lua_load(L, luaZ_buffer, buff, name);
# }

# Same as 5.2. So it's a simple call to lua_load.

# The bytes "55 48 89 e5" at 0x2269940 - let me check if this looks right for a simple wrapper.

# Let me also look for "lua_pcall" - in Lua 5.2, lua_pcall is:
# LUA_API int lua_pcall (lua_State *L, int nargs, int nresults, int errfunc) {
#   ...
# }
# This is more complex. It calls luaD_pcall internally.

# The bytes "55 48 89 e5" at 0x2268480 - this could be lua_pcall.

# But the fundamental issue is: calling either of these crashes.

# Let me try a completely different approach: Instead of guessing the address,
# let me find luaL_loadbuffer by looking at what SLL calls internally.

# In SLL, the CALL [0x374CC99] is an indirect call through a function pointer.
# At runtime, this function pointer table would contain the real address of luaL_loadbuffer.
# But in the static binary, it contains a relocation placeholder.

# Let me check: what is the relocation type at 0x374CC99 (file offset = 0x374CC99 + 0x4000 = 0x3750C99)?
# Actually wait, 0x374CC99 is not aligned to 8 bytes.
# So it can't be an 8-byte function pointer read.

# Let me re-examine. Maybe the instruction at SLL+0x1f is NOT a CALL [mem].
# Let me read the bytes more carefully.

print("\n\nRe-examining SLL+0x1f carefully:")
fo = va_to_fo(SLL_VA + 0x1f)
print(f"Bytes at +0x1f (fo=0x{fo:x}):")
print(' '.join(f'{data[fo+i]:02x}' for i in range(10)))

# Let me check: is there any chance the call is direct (E8 xx xx xx xx)?
# Or is it definitely FF 15 xx xx xx xx?

# Actually, let me also dump the first 20 instructions more carefully
# I'll convert with a better disassembler if needed, but let me just look at the raw hex
# for the full function

# Let me think about an alternative: maybe luaL_loadbuffer is called DIRECTLY from SLL,
# meaning there's a direct CALL instruction (E8 rel32) to it, not an indirect call.

# If so, I can find it by looking for a CALL instruction in SLL that targets
# an address that looks like luaL_loadbuffer code.

# luaL_loadbuffer would be a function that (in optimized form):
# 1. Takes 4 args: L (rdi), buff (rsi), sz (rdx), name (rcx)
# 2. Calls lua_load(L, luaZ_buffer, buff, name) with potentially same args
# 3. lua_load takes: L, reader, data, name
# 4. So luaL_loadbuffer probably sets up the reader function pointer

# In Lua 5.2 source, luaL_loadbuffer is literally:
# return lua_load(L, luaZ_buffer, buff, name);
# Where luaZ_buffer is a reader function.

# The compiled version would set up arguments:
# rdi = L (same)
# rsi = luaZ_buffer (a function pointer, loaded from static data)
# rdx = buff (3rd arg)
# rcx = name (4th arg)  
# Then CALL lua_load

# OR with tail call optimization: just JMP lua_load with args set up.

# Let me check the function at 0x2269940:
va = 0x2269940
fo_ = va_to_fo(va)
print(f"\n\nFunction at 0x{va:x}:")
for i in range(0, 48, 16):
    chunk = data[fo_+i:fo_+i+16]
    print(f"  +{i:#04x}: {' '.join(f'{b:02x}' for b in chunk)}")

# Also check 0x2268480
va2 = 0x2268480
fo2 = va_to_fo(va2)
print(f"\nFunction at 0x{va2:x}:")
for i in range(0, 48, 16):
    chunk = data[fo2+i:fo2+i+16]
    print(f"  +{i:#04x}: {' '.join(f'{b:02x}' for b in chunk)}")
