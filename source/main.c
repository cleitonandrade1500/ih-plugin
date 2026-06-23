#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lua.h>
#include <orbis/libkernel.h>
#include <orbis/Sysmodule.h>

int *__errno_location(void) {
    static int _errno = 0;
    return &_errno;
}

#include "Common.h"
#include "Syscall.h"

#define attr_public       __attribute__((visibility("default")))
#define attr_module_hidden __attribute__((weak)) __attribute__((visibility("hidden")))

#define SCRIPT_LOADLIBRARY_VA  0x1cef50
#define GAME_LUALOADBUFFER_VA  0x2269940
#define GAME_LUARUN_VA         0x225f0f0
#define SLL_GLOBAL_VA          0x372CC90

#define IH_CONFIG_PATH "/data/GoldHEN/ih_config.txt"
#define IH_BASE        "/data/GoldHEN/ih"

static uint64_t       g_base = 0;
static uint64_t       g_sll_addr = 0;
static uint8_t        g_sll_saved[14];
static int            g_hooked = 0;
static lua_State     *g_L = NULL;
static volatile int   g_trigger_done = 0;
static volatile int   g_calls_after = -1;
static volatile int   g_lua_ready = 0;
static volatile int   g_in_init = 0;

static int (*g_luaL_loadbuffer)(lua_State *, const char *, size_t, const char *) = NULL;
static int (*g_lua_run)(lua_State *, int, int) = NULL;

static const uint8_t g_jmp14[14] = {
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static void Notify(const char *msg) {
    OrbisNotificationRequest req;
    memset(&req, 0, sizeof(req));
    req.type = 0;
    req.useIconImageUri = 1;
    req.targetId = -1;
    strncpy(req.message, msg, sizeof(req.message) - 1);
    strncpy(req.iconUri, "cxml://psnotification/tex_icon_system", sizeof(req.iconUri) - 1);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static void install_hook(uint64_t addr, void *func) {
    uint8_t jmp[14];
    memcpy(jmp, g_jmp14, 14);
    *(uint64_t *)(jmp + 6) = (uint64_t)func;
    memcpy(g_sll_saved, (void *)addr, 14);
    sceKernelMprotect((void *)addr, 14, 0x7);
    memcpy((void *)addr, jmp, 14);
    g_hooked = 1;
    klog("IH: hook at 0x%lx\n", addr);
}

static void uninstall_hook(uint64_t addr) {
    if (!g_hooked) return;
    sceKernelMprotect((void *)addr, 14, 0x7);
    memcpy((void *)addr, g_sll_saved, 14);
    g_hooked = 0;
}

static char *read_file(const char *path, size_t *outsz) {
    if (!path) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseeko(f, 0, SEEK_END);
    off_t sz = ftello(f);
    fseeko(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    if (outsz) *outsz = n;
    return buf;
}

static int run_lua(lua_State *L, const char *code, size_t len, const char *name) {
    if (!code) return -1;
    int st = g_luaL_loadbuffer(L, code, len, name ? name : "ih");
    if (st != 0) return st;
    return g_lua_run(L, 0, 0);
}

static int run_lua_str(lua_State *L, const char *code, const char *name) {
    return run_lua(L, code, strlen(code), name);
}

static void apply_config(lua_State *L) {
    char *cfg = read_file(IH_CONFIG_PATH, NULL);
    if (!cfg) {
        klog("IH: no config file at %s\n", IH_CONFIG_PATH);
        return;
    }
    klog("IH: config loaded (%zu bytes)\n", strlen(cfg));

    int applied = 0;
    char *line = cfg;
    while (line && *line) {
        while (*line == ' ' || *line == '\t' || *line == '\r') line++;
        if (*line == '\n' || *line == '#' || *line == '\0') {
            while (*line && *line != '\n') line++;
            if (*line == '\n') line++;
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            while (*line && *line != '\n') line++;
            if (*line == '\n') line++;
            continue;
        }
        *eq = '\0';
        char *name = line;
        char *val_str = eq + 1;
        while (*val_str && (*val_str == ' ' || *val_str == '\t')) val_str++;
        char *end = val_str;
        while (*end && *end != '\n' && *end != '\r' && *end != ' ' && *end != '\t') end++;
        char save = *end;
        *end = '\0';

        int val = atoi(val_str);
        char cmd[512];
        snprintf(cmd, sizeof(cmd),
            "local v=Ivars['%s']\n"
            "if v then v:SetSetting(%d) end\n",
            name, val);
        int r = run_lua_str(L, cmd, "ih_cfg");
        if (r == 0) {
            klog("IH: config %s=%d OK\n", name, val);
            applied++;
        } else {
            klog("IH: config %s=%d FAIL (%d)\n", name, val, r);
        }

        *end = save;
        line = end;
        while (*line && *line != '\n') line++;
        if (*line == '\n') line++;
    }
    free(cfg);

    if (applied > 0) {
        char n[96];
        snprintf(n, sizeof(n), "IH: %d settings applied", applied);
        Notify(n);
    }
}

static int is_ih_path(const char *path) {
    if (!path) return 0;
    return (strstr(path, "/Assets/tpp/script/ih/") != NULL ||
            strstr(path, "/mod/modules/") != NULL ||
            strstr(path, "/Assets/tpp/script/list/") != NULL ||
            strstr(path, "/Assets/tpp/script/lib/") != NULL);
}

static int lua_loader(lua_State *L, const char *path) {
    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s%s", IH_BASE, path);
    klog("IH: C-loader: %s\n", fpath);
    size_t sz;
    char *code = read_file(fpath, &sz);
    if (!code) { klog("IH: C-loader: file not found\n"); return -1; }
    int st = g_luaL_loadbuffer(L, code, sz, path);
    free(code);
    if (st != 0) { klog("IH: C-loader: loadbuffer FAIL %d\n", st); return st; }
    return g_lua_run(L, 0, 1);
}

static void trigger_ih_init(lua_State *L) {
    klog("IH: trigger... L=%p\n", L);
    if (!g_luaL_loadbuffer || !g_lua_run) { klog("IH: fn ptrs NULL\n"); return; }

    g_in_init = 1;

    const char *bootstrap =
        "IHH = {}\n"
        "IHH._VERSION = 17\n"
        "_IHHook = 17\n"
        "function IHH.Init() end\n"
        "function IHH.InitMain(v) end\n"
        "function IHH.Log(lv,msg) end\n"
        "function IHH.FileExists(p) return false end\n"
        "function IHH.GetGamePath() return '" IH_BASE "/' end\n"
        "IHH.Init()\n";

    run_lua_str(L, bootstrap, "ih_bootstrap");
    klog("IH: bootstrap done\n");

    klog("IH: loading InfInit.lua from C...\n");
    char *ih_code = read_file(IH_BASE "/Assets/tpp/script/ih/InfInit.lua", NULL);
    if (ih_code) {
        Notify("IH: InfInit found");
        int st3 = run_lua_str(L, ih_code, "InfInit.lua");
        free(ih_code);
        if (st3 == 0) {
            Notify("IH: InfInit OK");
            const char *mods[] = {"InfCore","InfInspect","InfUtil",
                "InfHooks","Ivars","IvarProc"};
            int nmods = 6;
            int loaded = 0;
            char ck[128];
            for (int i = 0; i < nmods; i++) {
                snprintf(ck, sizeof(ck),
                    "if not %s then error('missing') end", mods[i]);
                if (run_lua_str(L, ck, "ck") == 0) loaded++;
            }
            {   char n[96];
                snprintf(n, sizeof(n), "IH: %d/%d mods", loaded, nmods);
                Notify(n);
            }
        } else {
            Notify("IH: InfInit FAIL");
        }
    } else {
        Notify("IH: InfInit NOT FOUND");
    }

    g_lua_ready = 1;
    g_in_init = 0;

    Notify("IH: ready!");
    klog("IH: applying config...\n");
    apply_config(L);
    klog("IH: trigger done\n");
}

typedef int (*sll_t)(void *);
static int sll_hook(void *L) {
    if (!g_L) {
        g_L = *(lua_State **)((char *)L + 8);
        g_calls_after = 0;
        klog("IH: captured script=%p L=%p\n", L, g_L);
    }

    if (g_calls_after >= 0) g_calls_after++;

    uninstall_hook(g_sll_addr);

    if (g_lua_ready && !g_in_init && g_L) {
        const char *path = lua_tostring(g_L, 1);
        if (path && is_ih_path(path)) {
            klog("IH: intercepting Script.LoadLibrary(%s) via C\n", path);
            int st = lua_loader(g_L, path);
            if (st == 0) {
                klog("IH: C-loaded %s OK\n", path);
                install_hook(g_sll_addr, sll_hook);
                return 1;
            }
            klog("IH: C-load FAIL for %s (st=%d), fallback to original\n", path, st);
        }
    }

    int result = ((sll_t)g_sll_addr)(L);

    if (!g_trigger_done && g_calls_after >= 5) {
        g_trigger_done = 1;
        klog("IH: triggering\n");
        g_hooked = 0;
        trigger_ih_init(g_L);
        klog("IH: init complete\n");
        if (g_lua_ready) {
            install_hook(g_sll_addr, sll_hook);
        }
    } else {
        install_hook(g_sll_addr, sll_hook);
    }

    return result;
}

static void init_hooks(void) {
    struct proc_info info;
    memset(&info, 0, sizeof(info));
    sceKernelUsleep(2000000);

    if (sys_sdk_proc_info(&info) != 0) {
        Notify("IH: proc_info FAILED");
        klog("IH: sys_sdk_proc_info failed\n");
        return;
    }

    if (!__sync_bool_compare_and_swap(&g_base, 0, info.base_address)) {
        klog("IH: already initialized (base=0x%lx), skipping\n", g_base);
        return;
    }

    klog("IH: base=0x%lx titleid=%s\n", g_base, info.titleid);

    g_sll_addr = g_base + SCRIPT_LOADLIBRARY_VA;
    g_luaL_loadbuffer = (void *)(g_base + GAME_LUALOADBUFFER_VA);
    g_lua_run = (void *)(g_base + GAME_LUARUN_VA);

    klog("IH: SLL=0x%lx load=0x%lx run=0x%lx\n",
         g_sll_addr, (uint64_t)g_luaL_loadbuffer, (uint64_t)g_lua_run);

    klog("IH: installing hook...\n");
    install_hook(g_sll_addr, sll_hook);
    klog("IH: hook installed\n");

    Notify("IH: hooks OK!");
    klog("IH: init_hooks complete\n");
}

attr_public const char *g_pluginName    = "ih_ps4";
attr_public const char *g_pluginDesc    = "IH on PS4";
attr_public const char *g_pluginAuth    = "Codex";
attr_public uint32_t    g_pluginVersion = 0x00000100;

static volatile int g_plugin_loaded = 0;

static void *plugin_thread(void *arg) {
    (void)arg;
    init_hooks();
    return NULL;
}

int attr_module_hidden module_start(size_t a, const void *b) { (void)a;(void)b;return 0; }
int attr_module_hidden module_stop(size_t a, const void *b) { (void)a;(void)b;return 0; }

int32_t attr_public plugin_load(int32_t a, const char *b[]) {
    (void)a;(void)b;
    if (__sync_lock_test_and_set(&g_plugin_loaded, 1) != 0) return 0;
    Notify("IH: v27 loaded!");
    OrbisPthread thr;
    scePthreadCreate(&thr, NULL, plugin_thread, NULL, "ih_init");
    return 0;
}

int32_t attr_public plugin_unload(int32_t a, const char *b[]) {
    (void)a;(void)b;
    if (g_hooked) uninstall_hook(g_sll_addr);
    return 0;
}
