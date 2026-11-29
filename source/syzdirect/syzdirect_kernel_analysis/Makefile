CUR_DIR := $(CURDIR)
ANALYZER_DIR := $(CUR_DIR)/src
ANALYZER_BUILD := $(CUR_DIR)/build

# Support either custom LLVM_BUILD or system-installed LLVM 19 / 18 via llvm-config
ifdef LLVM_BUILD
	LLVM_CONFIG ?= $(LLVM_BUILD)/bin/llvm-config
	CC ?= $(LLVM_BUILD)/bin/clang
	CXX ?= $(LLVM_BUILD)/bin/clang++
else
	LLVM_CONFIG ?= $(shell which llvm-config-19 llvm-config-18 llvm-config 2>/dev/null | head -n 1)
	CC ?= $(shell which clang-19 clang-18 clang gcc 2>/dev/null | head -n 1)
	CXX ?= $(shell which clang++-19 clang++-18 clang++ g++ 2>/dev/null | head -n 1)
endif

LLVM_DIR ?= $(shell $(LLVM_CONFIG) --cmakedir 2>/dev/null)
UNAME := $(shell uname)
ifeq ($(UNAME), Linux)
	NPROC := $(shell nproc)
else
	NPROC := $(shell sysctl -n hw.ncpu 2>/dev/null || echo 4)
endif

build_analyzer_func = \
	(test -n "$(LLVM_DIR)" || (echo "Error: Could not find llvm-config (set LLVM_CONFIG or LLVM_BUILD)"; exit 1)) && \
	(mkdir -p $(2) \
		&& cd $(2) \
		&& CC=$(CC) CXX=$(CXX) \
			cmake $(1) \
				-DCMAKE_BUILD_TYPE=Release \
				-DLLVM_DIR=$(LLVM_DIR) \
				-DCMAKE_CXX_FLAGS_RELEASE="-std=c++17 -fno-rtti -fPIC -g" \
		&& make -j$(NPROC))

all: target_analyzer

target_analyzer:
	$(call build_analyzer_func,$(ANALYZER_DIR),$(ANALYZER_BUILD))

clean:
	rm -rf $(ANALYZER_BUILD)
