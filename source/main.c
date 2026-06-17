#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <orbis/libkernel.h>

#define GOLDHEN_PATH "/data/GoldHEN"
#define IH_PATH "/data/GoldHEN/patches/IH"
#define TEX_ICON_SYSTEM "cxml://psnotification/tex_icon_system"

#define attr_public __attribute__((visibility("default")))
#define attr_module_hidden __attribute__((weak)) __attribute__((visibility("hidden")))

#define u8  uint8_t
#define u16 uint16_t
#define u32 uint32_t
#define u64 uint64_t
#define s8  int8_t
#define s16 int16_t
#define s32 int32_t
#define s64 int64_t

// GoldHEN plugin metadata
attr_public const char *g_pluginName = "ih_lua_loader";
attr_public const char *g_pluginDesc = "Infinite Heaven Lua Loader";
attr_public const char *g_pluginAuth = "Codex CLI";
attr_public uint32_t g_pluginVersion = 0x00000100;

// Notification helper
void Notify(const char *msg) {
    OrbisNotificationRequest Buffer;
    Buffer.type = 0;
    Buffer.unk3 = 0;
    Buffer.useIconImageUri = 1;
    Buffer.targetId = -1;
    strcpy(Buffer.message, msg);
    strcpy(Buffer.iconUri, TEX_ICON_SYSTEM);
    sceKernelSendNotificationRequest(0, &Buffer, sizeof(Buffer), 0);
}

// GoldHEN plugin entry points
int32_t attr_public plugin_load(int32_t argc, const char* argv[]) {
    // Criar diretórios do Infinite Heaven
    sceKernelMkdir(IH_PATH, 0777);
    sceKernelMkdir(IH_PATH "/Tpp", 0777);
    sceKernelMkdir(IH_PATH "/Assets", 0777);
    sceKernelMkdir(IH_PATH "/GameDir", 0777);
    
    // Arquivo de debug
    int fd = sceKernelOpen(GOLDHEN_PATH "/plugins/ih_loaded.txt", 0x602, 0777);
    if (fd >= 0) {
        sceKernelWrite(fd, "IH Plugin Loaded OK!\n", 20);
        sceKernelClose(fd);
    }
    
    Notify("IH Loader Loaded!");
    return 0;
}

int32_t attr_public plugin_unload(int32_t argc, const char* argv[]) {
    Notify("IH Loader Unloaded!");
    return 0;
}

// Module entries (called by PS4 kernel)
s32 attr_module_hidden module_start(s64 argc, const void *args) {
    return 0;
}

s32 attr_module_hidden module_stop(s64 argc, const void *args) {
    return 0;
}
