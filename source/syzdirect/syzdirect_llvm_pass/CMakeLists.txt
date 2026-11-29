cmake_minimum_required(VERSION 3.16)
project(SyzDirectPass LANGUAGES C CXX)

find_package(LLVM REQUIRED CONFIG)
message(STATUS "Found LLVM ${LLVM_PACKAGE_VERSION} in ${LLVM_DIR}")

separate_arguments(LLVM_DEFINITIONS_LIST NATIVE_COMMAND ${LLVM_DEFINITIONS})
add_definitions(${LLVM_DEFINITIONS_LIST})
include_directories(${LLVM_INCLUDE_DIRS})

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(SyzDirectPass MODULE SyzDirectPass.cpp)

target_compile_options(SyzDirectPass PRIVATE
    -fno-rtti
    -fPIC
    -Wall
    -Wextra
)

# On Linux, symbols are resolved against the host clang/opt binary when loaded
# via -fpass-plugin, so do not link libLLVM statically into the plugin.
if(APPLE)
    target_link_options(SyzDirectPass PRIVATE -undefined dynamic_lookup)
endif()
