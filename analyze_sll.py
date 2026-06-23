#!/usr/bin/env python3
"""Analyze Script.LoadLibrary from eboot.bin to find all internal calls."""
import struct

EBOOT = "/tmp/opencode/eboot.bin"

with open(EBOOT, "rb") as f:
    data = f.read()

SECOND_LOAD_FILE_OFF = 0x3734000
SECOND_LOAD_VA      = 0x3730000
OFFSET = SECOND_LOAD_FILE_OFF - SECOND_LOAD_VA  # 0x3734000 - 0x3730000 = 0x4000

def va_to_file(va):
    if va >= 0x3730000:
        return va + OFFSET
    return None  # first load

def read_8(va):
    fo = va_to_file(va)
    if fo is None or fo + 8 > len(data):
        return None
    return struct.unpack_from('<Q', data, fo)[0]

def read_4(va):
    fo = va_to_file(va)
    if fo is None or fo + 4 > len(data):
        return None
    return struct.unpack_from('<I', data, fo)[0]

def read_byte(va):
    fo = va_to_file(va)
    if fo is None or fo >= len(data):
        return None
    return data[fo]

SLL_VA = 0x1cef50

def disasm_at(va, n=50):
    """Simple linear scan to extract CALL and JMP instructions."""
    results = []
    pos = va
    end = va + n
    while pos < end and pos < len(data) + SECOND_LOAD_VA - SECOND_LOAD_FILE_OFF:
        fo = va_to_file(pos)
        if fo is None or fo >= len(data):
            break
        b = data[fo]
        if b == 0x00:
            results.append((pos - va, 1, "nop"))
            pos += 1
            continue
        # CALL rel32
        if b == 0xE8 and fo + 4 < len(data):
            disp = struct.unpack_from('<i', data, fo+1)[0]
            target = pos + 5 + disp
            results.append((pos - va, 5, f"call {hex(target)}"))
            pos += 5
            continue
        # JMP rel32
        if b == 0xE9 and fo + 4 < len(data):
            disp = struct.unpack_from('<i', data, fo+1)[0]
            target = pos + 5 + disp
            results.append((pos - va, 5, f"jmp {hex(target)}"))
            pos += 5
            continue
        # CALL [rip+disp]  FF 15 ...
        if b == 0xFF and fo + 1 < len(data):
            rm = data[fo+1]
            if (rm & 0xC7) == 0x15:  # mod=00, reg=010 (call), rm=101 (RIP-relative)
                disp = struct.unpack_from('<i', data, fo+2)[0]
                ptr_addr = pos + 6 + disp
                results.append((pos - va, 6, f"call [{hex(ptr_addr)}]"))
                pos += 6
                continue
            if (rm & 0x38) == 0x10 and (rm & 0xC7) == 0x05:  # mod=00, reg=010 (CALL), rm=101 (RIP-relative) for FF /2
                # Actually, that's the same as above. Let me be more precise.
                pass
            # JMP [rip+disp] FF 25 ...
            if (rm & 0xC7) == 0x25:
                disp = struct.unpack_from('<i', data, fo+2)[0]
                ptr_addr = pos + 6 + disp
                results.append((pos - va, 6, f"jmp [{hex(ptr_addr)}]"))
                pos += 6
                continue
        # JMP [r64] FF 20, FF 60 xx, FF A0 xx xx xx xx
        if b == 0xFF and fo + 1 < len(data):
            rm = data[fo+1]
            reg = (rm >> 3) & 7
            mod = rm >> 6
            rm_val = rm & 7
            if reg == 4:  # JMP group
                if mod == 0 and rm_val == 4:  # SIB
                    if fo + 2 < len(data):
                        sib = data[fo+2]
                        if sib & 0xC0 == 0x00:  # base=0 -> base is rsp or r12
                            # REX.W prefix might be present
                            pass
                pass
        
        # Skip multi-byte NOP / prefix heavy
        # For 0F-prefixed
        if b == 0x0F and fo + 1 < len(data):
            ob = data[fo+1]
            if ob == 0x1F:  # NOP with modrm
                modrm = data[fo+2] if fo + 2 < len(data) else 0
                mod = modrm >> 6
                if mod == 0:
                    len_ = 6
                elif mod == 1:
                    len_ = 7
                else:
                    len_ = 6
                results.append((pos - va, len_, "nop"))
                pos += len_
                continue
            # skip other 0F two-byte
            pos += 2
            continue
        
        # REX.W prefix (0x48, 0x49, 0x4a-0x4f) followed by opcode
        if b in (0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f):
            prefix = b
            b2 = data[fo+1] if fo + 1 < len(data) else 0
            # MOV r64, r/m64 with RIP-relative: 8B 05/0D/15/1D/25/2D/35/3D
            if b2 == 0x8B and fo + 2 < len(data):
                rm = data[fo+2]
                if (rm & 0xC7) == 0x05:  # mod=00, reg=xxx, rm=101 (RIP-relative)
                    disp = struct.unpack_from('<i', data, fo+3)[0]
                    target_va = pos + 7 + disp
                    results.append((pos - va, 7, f"mov r{(prefix>>1)&7}? [{hex(target_va)}]"))
                    pos += 7
                    continue
            # LEA r64, [r/m64]: 8D 05/0D/...
            if b2 == 0x8D and fo + 2 < len(data):
                rm = data[fo+2]
                if (rm & 0xC7) == 0x05:
                    disp = struct.unpack_from('<i', data, fo+3)[0]
                    target = pos + 7 + disp
                    reg_num = ((prefix & 4) << 1) | ((rm >> 3) & 7)
                    reg_names = ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"]
                    rn = reg_names[reg_num] if reg_num < 16 else f"r{reg_num}"
                    results.append((pos - va, 7, f"lea {rn}, [{hex(target)}]"))
                    pos += 7
                    continue
            # CMP/ADD/SUB etc with RIP-relative
            # MOV [rip+disp], r64: 89 05/0D/...
            if b2 in (0x89,) and fo + 2 < len(data):
                rm = data[fo+2]
                if (rm & 0xC7) == 0x05:
                    disp = struct.unpack_from('<i', data, fo+3)[0]
                    target = pos + 7 + disp
                    pos += 7
                    continue
            # Push/pop might follow REX
            pos += 2
            continue
        
        # Simple length guesses for common instructions
        # push/pop r64 = 1 byte
        # mov r64, imm = 10 bytes (REX + B8-FF + 8 byte imm)
        # add/sub/cmp/and/or/xor r64, imm32 = 3-7 bytes
        # call r64 = 2 bytes
        # ret = 1 byte
        # int3 = 1 byte
        
        # Recognize PUSH r64
        if b in (0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57):
            results.append((pos - va, 1, "push"))
            pos += 1
            continue
        if b in (0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f):
            results.append((pos - va, 1, "pop"))
            pos += 1
            continue
        if b == 0xC3:
            results.append((pos - va, 1, "ret"))
            pos += 1
            continue
        if b == 0xCC:
            results.append((pos - va, 1, "int3"))
            pos += 1
            continue
        if b == 0x90:
            results.append((pos - va, 1, "nop"))
            pos += 1
            continue
        
        # SUB rsp, imm32: 48 81 EC xx xx xx xx or 48 83 EC xx
        if b == 0x48 and fo + 1 < len(data):
            b2 = data[fo+1]
            if b2 == 0x83 and fo + 3 < len(data):
                rm = data[fo+2]
                if rm == 0xEC:
                    imm = struct.unpack_from('<b', data, fo+3)[0]
                    results.append((pos - va, 4, f"sub rsp, {imm}"))
                    pos += 4
                    continue
            elif b2 == 0x81 and fo + 6 < len(data):
                rm = data[fo+2]
                if rm == 0xEC:
                    imm = struct.unpack_from('<i', data, fo+3)[0]
                    results.append((pos - va, 7, f"sub rsp, {hex(imm)}"))
                    pos += 7
                    continue
            elif b2 == 0x89 and fo + 2 < len(data):
                rm = data[fo+2]
                if (rm >> 3) == 5:  # MOV [r64+disp], r64 or similar
                    pass
                # Skip - just a MOV
                pos += 3
                continue
        
        # CALL r64: FF Dx
        if b == 0xFF and fo + 1 < len(data):
            rm = data[fo+1]
            if (rm & 0x38) == 0x10:  # reg = 010 (CALL)
                # CALL r/m64 (register)
                if (rm & 0xC7) in (0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7):
                    reg_idx = rm & 7
                    reg_names = ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"]
                    results.append((pos - va, 2, f"call {reg_names[reg_idx]}"))
                    pos += 2
                    continue
        
        # JMP r64: FF E0+ or FF 20+ (group 4)
        if b == 0xFF and fo + 1 < len(data):
            rm = data[fo+1]
            if (rm & 0x38) == 0x20:  # reg = 100 (JMP)
                if (rm & 0xC7) in (0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7):
                    reg_idx = rm & 7
                    results.append((pos - va, 2, f"jmp r{reg_idx}"))
                    pos += 2
                    continue
        
        # Default: skip 1 byte  
        results.append((pos - va, 1, f"db {hex(b)}"))
        pos += 1
    
    return results

print("=== Script.LoadLibrary (VA 0x1cef50) disassembly ===")
instrs = disasm_at(SLL_VA, 80)
for off, length, text in instrs:
    print(f"  SLL+{off:#04x} ({off:3d}): {text}")

# Now look for calls and jumps
print("\n=== Direct function calls ===")
for off, length, text in instrs:
    if text.startswith("call"):
        print(f"  SLL+{off:#04x} -> {text}")

print("\n=== Indirect calls through data pointers ===")
for off, length, text in instrs:
    if text.startswith("call [") or text.startswith("jmp ["):
        # Extract hex address
        addr_str = text.split("[")[1].split("]")[0]
        addr = int(addr_str, 16)
        ptr_val = read_8(addr)
        if ptr_val is not None:
            # Also try reading 4 bytes
            ptr4 = read_4(addr)
            print(f"  SLL+{off:#04x}: {text}")
            print(f"    @{hex(addr)}: 8-byte=0x{ptr_val:016x} 4-byte=0x{ptr4:08x}" if ptr4 is not None else f"    @{hex(addr)}: 8-byte=0x{ptr_val:016x}")
        else:
            print(f"  SLL+{off:#04x}: {text} @{hex(addr)} (out of range)")

# Also look for MOV loads of function pointers
print("\n=== RIP-relative MOV (function pointer loads) ===")
for off, length, text in instrs:
    if text.startswith("mov") and "[" in text:
        addr_str = text.split("[")[1].split("]")[0]
        try:
            addr = int(addr_str, 16)
            ptr_val = read_8(addr)
            print(f"  SLL+{off:#04x}: {text} -> val=0x{ptr_val:016x}" if ptr_val is not None else f"  SLL+{off:#04x}: {text} (out of range)")
        except:
            print(f"  SLL+{off:#04x}: {text}")

# Now let's try a different approach - look at the bytes before the call to find what register holds the function pointer
print("\n=== Detailed call analysis ===")
# Let me disassemble more carefully around call instructions using the raw bytes
# SLL at VA 0x1cef50
# Let me dump the raw bytes
import binascii
fo = va_to_file(SLL_VA)
raw = data[fo:fo+80]
print("Raw bytes at SLL:")
for i in range(0, len(raw), 16):
    hex_str = binascii.hexlify(raw[i:i+16]).decode()
    print(f"  {SLL_VA+i:08x}: {hex_str}")
