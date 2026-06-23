# Ghidra PS4 Analysis Guide

## Confirmed Addresses (VA in eboot.bin)

| Function | VA | How Found |
|---|---|---|
| Script.LoadLibrary handler | `0x1cef50` | LEA "LoadLibrary" at `0x1ce202`, rdx=handler at `0x1ce209` |
| LoadLibrary registration | `0x1ce130` | LEA "LoadLibrary" string (`0x27b644f`) at offset +0xd2 |
| lua_tolstring (get arg1) | `0x225f0f0` | Called as `lua_tolstring(L, 1, NULL)` from handler |
| Lua typenames table | `0x2a160b6` | nil/boolean/userdata/number/string/table/function/thread |
| CityHash64 | `0x223cea0` | Prologue `55 41 57 41 56 41 55 41 54 53` |
| "LoadLibrary" string | `0x27b644f` | Used in registration lea rsi |
| "GetScript" string | `0x27b641a` | Same module, 12 bytes earlier |
| Lua 5.1 version string | `0x2a15d86` | "Lua 5.1" at file offset `0x2a19d86` |

## Registered Script module functions

| Name | Handler VA | Offset in handler func |
|---|---|---|
| GetScript | `0x1ceb80` | +0x70 |
| ReloadAll | `0x1ceee0` | +0x86 |
| DebugSetAlwaysLoadingFileEnabled | `0x1cef40` | +0x9c |
| **LoadLibrary** | **`0x1cef50`** | **+0xb2** |
| LoadLibraryAsync | `0x1cf070` | +0xcf |
| IsLoadingLibrary | `0x1cf210` | +0xfe |

## Call chain of LoadLibrary handler

```
0x1cef50: Script.LoadLibrary (lua_State *L)
  0x225f0f0 - lua_tolstring(L, 1, NULL)  → get path
  0x48290   - Fox string ctor from C string
  0x1c2880  - Fox string op (path construction)
  0x3870    - tail jmp to sso string free
  0x100d30  - string op
  0x103370  - Fox string op
  0x1d1200  - file lookup → calls 0x44b50
  0x1036b0  - Fox string op
  0x1693f0  - refcount op (called 2x)
  0x1c2e90  - Fox function
  0x1c29e0  - Fox function
  0x1c29c0  - SSO string check
```

## Lua 5.1.5 function signatures we need

### luaL_loadbuffer (AuxLib)
```c
int luaL_loadbuffer(lua_State *L, const char *buff, size_t sz, const char *name);
```
- Returns compiled chunk on Lua stack
- Internally creates `LoadS { buff, sz }` struct on C stack
- Calls `lua_load(L, getS, &ls, name)` with getS as reader callback

### getS (static reader callback in lauxlib.c)
```c
static const char *getS(lua_State *L, void *ud, size_t *size) {
    LoadS *ls = (LoadS*)ud;
    if (ls->size == 0) return NULL;
    *size = ls->size;
    ls->size = 0;
    return ls->s;
}
```
- x64: rdi=L(unused), rsi=ud(LoadS*), rdx=*size(output)
- Distinctive: `mov rax,[rsi+8]; test rax,rax; jz; mov [rdx],rax; ...`

### luaZ_init (internal)
```c
int luaZ_init(lua_State *L, ZIO *z, lua_Reader reader, void *data);
```
- x64: rdi=L, rsi=z, rdx=reader, rcx=data
- Very short: stores 3 words, returns 0

## Ghidra Steps

1. Open eboot.bin with GhidraPS4Loader
2. Navigate to VA `0x1cef50` → Script.LoadLibrary handler
3. Inside that function, search for CALL instructions
4. Look for a call that matches luaL_loadbuffer profile:
   - Takes 4 args (rcx = name string, rdx = size, rsi = buff, rdi = L)
   - Is followed by a call to lua_pcall (3 args: edx=errfunc, esi=nresults, ecx=nargs, rdi=L)
5. The address of this call target = **luaL_loadbuffer VA**

## lua_pcall identification

In Ghidra, find the function that:
- Has 4 parameters (L, nargs, nresults, errfunc)  
- Internally saves L->top - nargs on stack
- Followed by call to luaD_pcall
- Has string references to "attempt to call" error messages nearby

## Hardcoded Offsets for PRX (if needed)

If runtime scanning fails, set these in main.c:

```c
#define SCRIPT_LOADLIBRARY_VA  0x1cef50  /* confirmed */
#define LUA_TOLSTRING_VA       0x225f0f0 /* confirmed */
#define LUA_LLB_VA             0xXXXXXX  /* NEED FROM GHIDRA */
#define LUA_PCALL_VA           0xXXXXXX  /* optional */
```
