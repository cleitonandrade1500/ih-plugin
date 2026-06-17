# Makefile for Infinite Heaven PS4 GoldHEN Plugin
# Target: CUSA05610 (MGSV: The Definitive Experience)

TARGET       := ih_loader
TARGET_PRX   := $(TARGET).prx
TARGET_ELF   := $(TARGET).elf
TARGET_OELF  := $(TARGET).oelf

# Dirs
SOURCE_DIR   := source
BUILD_DIR    := build
COMMON_DIR   := common

# Toolchain - configure these for your setup
OO_PS4_TOOLCHAIN ?= $(CURDIR)/OpenOrbis-PS4-Toolchain
GOLDHEN_SDK    ?= $(CURDIR)/GoldHEN_SDK

# Prefer create-fself from toolchain, fallback to local build
CREATE_FSELF   ?= $(OO_PS4_TOOLCHAIN)/bin/linux/create-fself
ifeq ($(wildcard $(CREATE_FSELF)),)
    CREATE_FSELF := $(CURDIR)/create-fself/bin/create-fself
endif

# Tools
CC  := clang
CXX := clang++
LD  := ld.lld

# C flags
CFLAGS   := --target=x86_64-pc-freebsd12-elf -fPIC -funwind-tables -c \
            -isysroot $(OO_PS4_TOOLCHAIN) -isystem $(OO_PS4_TOOLCHAIN)/include \
            -I$(GOLDHEN_SDK)/include -Iinclude -I$(COMMON_DIR) \
            -D__FINAL__=1 -D__USE_PRINTF__ -Wall -O2

# Link flags
LDFLAGS  := -m elf_x86_64 -pie --export-dynamic \
            --script $(OO_PS4_TOOLCHAIN)/link.x -e _init --eh-frame-hdr \
            -L$(OO_PS4_TOOLCHAIN)/lib -L$(GOLDHEN_SDK) \
            -lSceLibcInternal -lkernel -lGoldHEN_Hook -lSceSysmodule

# Source files
CFILES   := $(wildcard $(SOURCE_DIR)/*.c)
CPPFILES := $(wildcard $(SOURCE_DIR)/*.cpp)
OBJS     := $(patsubst $(SOURCE_DIR)/%.c, $(BUILD_DIR)/%.o, $(CFILES)) \
            $(patsubst $(SOURCE_DIR)/%.cpp, $(BUILD_DIR)/%.o, $(CPPFILES))

# CRT from GoldHEN SDK
CRT_O    := $(GOLDHEN_SDK)/build/crtprx.o

# Check if create-fself exists
HAVE_FSELF := $(shell command -v $(CREATE_FSELF) 2>/dev/null)

.PHONY: all clean toolchain create-fself

all: check-env $(BUILD_DIR) $(TARGET_PRX)

check-env:
	@if [ ! -d "$(OO_PS4_TOOLCHAIN)" ]; then \
		echo "ERROR: OpenOrbis Toolchain not found at $(OO_PS4_TOOLCHAIN)"; \
		echo "Run: git clone https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain.git"; \
		exit 1; \
	fi
	@if [ ! -d "$(GOLDHEN_SDK)" ]; then \
		echo "ERROR: GoldHEN SDK not found at $(GOLDHEN_SDK)"; \
		echo "Run: git clone https://github.com/GoldHEN/GoldHEN.git GoldHEN_SDK && cd GoldHEN_SDK && make"; \
		exit 1; \
	fi
	@if [ ! -f "$(CRT_O)" ]; then \
		echo "CRT not found, building GoldHEN SDK..."; \
		cd "$(GOLDHEN_SDK)" && make; \
	fi
	@echo "Using toolchain: $(OO_PS4_TOOLCHAIN)"
	@echo "Using GoldHEN SDK: $(GOLDHEN_SDK)"
	@echo "Using create-fself: $(CREATE_FSELF)"

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: $(SOURCE_DIR)/%.c
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR)/%.o: $(SOURCE_DIR)/%.cpp
	$(CXX) $(CFLAGS) -o $@ $<

$(TARGET_ELF): $(OBJS)
	$(LD) $(CRT_O) $(OBJS) -o $(BUILD_DIR)/$(TARGET_ELF) $(LDFLAGS)

$(TARGET_OELF): $(TARGET_ELF)
	OO_PS4_TOOLCHAIN=$(OO_PS4_TOOLCHAIN) \
	$(CREATE_FSELF) \
		-in=$(BUILD_DIR)/$(TARGET_ELF) \
		-out=$(BUILD_DIR)/$(TARGET_OELF) \
		--lib=$(BUILD_DIR)/$(TARGET_PRX) \
		--paid=0x3800000000000011

$(TARGET_PRX): $(TARGET_OELF)
	@echo ""
	@echo "=== Build Complete ==="
	@ls -la $(BUILD_DIR)/$(TARGET_PRX)
	@echo "=== Plugin ready for PS4 ==="

# Download and setup toolchain
toolchain:
	@echo "Downloading OpenOrbis Toolchain..."
	git clone --depth=1 https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain.git
	@echo "Downloading GoldHEN SDK..."
	git clone --depth=1 https://github.com/GoldHEN/GoldHEN.git GoldHEN_SDK
	cd GoldHEN_SDK && make
	@echo "Toolchain setup complete!"

# Build create-fself from source
create-fself:
	@echo "Building create-fself from source..."
	git clone --depth=1 https://github.com/OpenOrbis/create-fself.git
	cd create-fself && go build -o bin/create-fself ./cmd/create-fself/
	@echo "create-fself built at create-fself/bin/create-fself"

clean:
	rm -rf $(BUILD_DIR)

distclean: clean
	rm -rf OpenOrbis-PS4-Toolchain GoldHEN_SDK create-fself
