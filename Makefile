TARGET       := ih_ps4
TARGET_ELF   := $(TARGET).elf
TARGET_OELF  := $(TARGET).oelf
TARGET_PRX   := $(TARGET).prx

SOURCE_DIR   := source
BUILD_DIR    := build
LUA_DIR      := $(SOURCE_DIR)/lua

OO_TOOLCHAIN ?= $(CURDIR)/OO_Toolchain_Prebuild
OPENORBIS    ?= $(CURDIR)/OpenOrbis-PS4-Toolchain
GOLDHEN_SDK  ?= $(CURDIR)/GoldHEN_Plugins_SDK
CREATE_FSELF ?= $(OO_TOOLCHAIN)/bin/linux/create-fself
CRTPRX       ?= $(GOLDHEN_SDK)/build/crtprx.o

CC  := clang
LD  := ld.lld

CFLAGS   := --target=x86_64-pc-freebsd12-elf -ffreestanding -fPIC -c \
            -isysroot $(OO_TOOLCHAIN) -isystem $(OO_TOOLCHAIN)/include \
            -I$(OPENORBIS)/include \
            -I$(GOLDHEN_SDK)/include \
            -I$(LUA_DIR) \
            -D__FINAL__=1 -Wall -O2

LDFLAGS  := -m elf_x86_64 -pie --script $(OO_TOOLCHAIN)/link.x -e _init --eh-frame-hdr \
            -L$(OO_TOOLCHAIN)/lib \
            -L$(GOLDHEN_SDK) \
            -lSceLibcInternal -lkernel -lSceSysmodule \
            $(GOLDHEN_SDK)/libGoldHEN_Hook.a \
            --export-dynamic

# Lua 5.1.5 core files (each defines LUA_CORE itself)
LUA_SRCS := $(LUA_DIR)/lapi.c $(LUA_DIR)/lcode.c $(LUA_DIR)/ldebug.c \
            $(LUA_DIR)/ldo.c $(LUA_DIR)/ldump.c $(LUA_DIR)/lfunc.c \
            $(LUA_DIR)/lgc.c $(LUA_DIR)/llex.c $(LUA_DIR)/lmem.c \
            $(LUA_DIR)/lobject.c $(LUA_DIR)/lopcodes.c $(LUA_DIR)/lparser.c \
            $(LUA_DIR)/lstate.c $(LUA_DIR)/lstring.c $(LUA_DIR)/ltable.c \
            $(LUA_DIR)/ltm.c $(LUA_DIR)/lundump.c $(LUA_DIR)/lvm.c \
            $(LUA_DIR)/lzio.c $(LUA_DIR)/lauxlib.c

LUA_OBJS := $(patsubst $(LUA_DIR)/%.c,$(BUILD_DIR)/%.o,$(LUA_SRCS))

APP_OBJS := $(BUILD_DIR)/main.o

ALL_OBJS := $(APP_OBJS) $(LUA_OBJS)

all: $(BUILD_DIR)
	@echo "=== Compiling Lua 5.1.5 ==="
	$(MAKE) $(LUA_OBJS)
	@echo "=== Compiling main ==="
	$(CC) $(CFLAGS) -o $(BUILD_DIR)/main.o $(SOURCE_DIR)/main.c
	@echo "=== Linking ==="
	$(LD) $(CRTPRX) $(ALL_OBJS) -o $(BUILD_DIR)/$(TARGET_ELF) $(LDFLAGS)
	@echo "=== Creating PRX (SELF) ==="
	OO_PS4_TOOLCHAIN=$(OO_TOOLCHAIN) $(CREATE_FSELF) \
		-in=$(BUILD_DIR)/$(TARGET_ELF) \
		-out=$(BUILD_DIR)/$(TARGET_OELF) \
		--lib=$(BUILD_DIR)/$(TARGET_PRX) \
		--paid=0x3800000000000011
	@echo ""
	@ls -la $(BUILD_DIR)/$(TARGET_PRX)

$(BUILD_DIR)/%.o: $(LUA_DIR)/%.c
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)
