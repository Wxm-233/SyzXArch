CUR_DIR := $(CURDIR)
BUILD_DIR := $(CUR_DIR)/build

# Auto-detect LLVM 19 / 18 / default llvm-config if not overridden by user
LLVM_CONFIG ?= $(shell which llvm-config-19 llvm-config-18 llvm-config 2>/dev/null | head -n 1)
LLVM_DIR ?= $(shell $(LLVM_CONFIG) --cmakedir 2>/dev/null)
CXX ?= $(shell which clang++-19 clang++-18 clang++ g++ 2>/dev/null | head -n 1)

NPROC := $(shell nproc 2>/dev/null || echo 4)

.PHONY: all clean

all: $(BUILD_DIR)/libSyzDirectPass.so

$(BUILD_DIR)/libSyzDirectPass.so: SyzDirectPass.cpp CMakeLists.txt
	@test -n "$(LLVM_DIR)" || (echo "Error: Could not find llvm-config (install llvm-18-dev or llvm-19-dev, or set LLVM_CONFIG=...)"; exit 1)
	mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && cmake $(CUR_DIR) \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_CXX_COMPILER=$(CXX) \
		-DLLVM_DIR=$(LLVM_DIR)
	cmake --build $(BUILD_DIR) -j$(NPROC)

clean:
	rm -rf $(BUILD_DIR)
