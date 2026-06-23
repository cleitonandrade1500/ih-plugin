# Infinite Heaven PS4 — GoldHEN Plugin PRX

Port of the PC mod **Infinite Heaven (IH)** to **MGSV: The Phantom Pain (CUSA05610)** on **PS4 9.00** via **GoldHEN plugin system**.

> **Author/Credit:** This PS4 port was made by **CleitonAndrade1500**  
> **Original IH:** [kapuragu/InfiniteHeaven](https://github.com/kapuragu/InfiniteHeaven)  
> **License:** Open source — do whatever you want, just give credit.

---

## How it Works

The PRX (`ih_ps4.prx`) hooks the game's `Script.LoadLibrary` function. When the game (or IH) tries to load an IH Lua script, the PRX intercepts the call, reads the `.lua` file directly from the filesystem using C `fopen`, compiles and executes it with the game's own Lua VM — **no AFR (Another File Redirect) needed**.

### Key Technical Details

- **File path:** All IH files live at `/data/GoldHEN/ih/` on the PS4
- **Config:** Settings at `/data/GoldHEN/ih_config.txt`
- **No controller menu supported** (pad input doesn't work from PRX context on 9.00)
- **No AFR dependency** — file access is done at the kernel level by the PRX itself
- **Static Lua 5.1.5** compiled into the PRX for internal operations (not used for IH loading)

---

## Installation (for users)

### Requirements
- PS4 9.00 FW with GoldHEN 2.3+
- FTP client (FileZilla, etc.)
- MGSV: TPP (CUSA05610)

### Steps

1. **Copy the PRX:**
   - Put `ih_ps4.prx` in `/data/GoldHEN/plugins/`

2. **Copy IH Lua files:**
   - Copy the entire contents of `ih_data/` to `/data/GoldHEN/ih/` on your PS4
   - Structure should be:
     ```
     /data/GoldHEN/ih/
       Assets/tpp/script/ih/*.lua    (core IH scripts)
       mod/modules/*.lua             (IH modules)
     ```

3. **Edit Plugins.ini:**
   - Add to `/data/GoldHEN/plugins.ini` under `[CUSA05610]`:
     ```
     /data/GoldHEN/plugins/ih_ps4.prx=true
     ```

4. **Create config file** (optional):
   - Create `/data/GoldHEN/ih_config.txt`
   - Format: `SettingName=value` (one per line, `#` for comments)
   - `0` = disabled, `1` = enabled
   - Example:
     ```
     # My IH settings
     Inf_Common_NoMissionFailed=1
     Inf_Common_NoTutorial=1
     Inf_Common_No reflex=1
     Inf_Common_InfiniteSuppressor=1
     Inf_Common_NoCt=1
     Inf_Common_InstantMenu=1
     ```

5. **Load the game** — you should see notifications:
   - `IH: hooks OK!`
   - `IH: InfInit found` / `IH: InfInit OK`
   - `IH: ready!`
   - `IH: X settings applied` (if you have a config file)

---

## For Modders / Developers

### Building from Source

Toolchain required:
- `OO_Toolchain_Prebuild` — FreeBSD 12 cross-compiler
- `GoldHEN_Plugins_SDK` — plugin SDK with hooks
- `OpenOrbis-PS4-Toolchain` — PS4 headers
- Static Lua 5.1.5 in `source/lua/`

```bash
make clean && make -j4
```

Output: `build/ih_ps4.prx`

### Architecture

```
source/main.c       — PRX entry, hook, file loading, config parsing
source/lua/         — Static Lua 5.1.5 (for internal use)
ih_data/            — IH Lua files to deploy to /data/GoldHEN/ih/
```

### How the Hook Works

1. PRX hooks `Script.LoadLibrary` at offset `0x1cef50` (CUSA05610 1.00)
2. After 5 calls, triggers IH init:
   - Runs a Lua bootstrap that defines IH globals
   - Loads `InfInit.lua` from `/data/GoldHEN/ih/`
   - Verifies core modules loaded
3. After init, the hook stays active:
   - Intercepts any Script.LoadLibrary call with IH paths (`/Assets/tpp/script/ih/`, `/mod/modules/`)
   - Reads the Lua file directly from `/data/GoldHEN/ih/<path>` via C `fopen`
   - Compiles and executes via `luaL_loadbuffer` + function call
   - For non-IH paths, passes through to the original function
4. Config file is parsed line-by-line, each setting applied via `Ivars[name]:SetSetting(valor)`

### Note on Status

This is a **work in progress**. Features may be added, changed, or removed at any time. The author makes no promises — use at your own risk. Don't ask for updates; they'll come if and when they come.

---

## Known Issues

- **Black screen on CCA return:** May happen with certain GoldHEN base patches enabled; disable `game_patch.prx` and `aio_fix_505.prx` in `[default]` section if needed
- **Boot-time Ivars (skipLogos, startOffline) don't work:** IH loads after the game initializes, so these settings are checked too late
- **No controller menu:** All settings via config file only
- **CUSA05610 only:** Other title IDs need different function offsets

## License

Open source. Do whatever you want with it, but give credit to the original IH creators and this PS4 port author.
