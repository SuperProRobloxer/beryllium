cmake_minimum_required(VERSION 3.18)
project(beryllium_studio_bridge LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(PLUG_INCLUDE_DIR "${REPO_ROOT}/crates/beryllium-plug/include")
set(PLUG_LIB_DIR "${REPO_ROOT}/target/release")

if(WIN32)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    set(PLUG_IMPORT_LIB "${PLUG_LIB_DIR}/beryllium_plug.dll.lib")
elseif(APPLE)
    set(PLUG_IMPORT_LIB "${PLUG_LIB_DIR}/libberyllium_plug.dylib")
else()
    set(PLUG_IMPORT_LIB "${PLUG_LIB_DIR}/libberyllium_plug.so")
endif()

# 1. Shared library: studio-bridge.dll / libstudio-bridge.so / libstudio-bridge.dylib
add_library(studio-bridge SHARED src/studio_bridge.cpp)
target_include_directories(studio-bridge PRIVATE "${PLUG_INCLUDE_DIR}")
target_compile_definitions(studio-bridge PRIVATE BE_BRIDGE_EXPORTS)
if(MSVC)
    target_compile_options(studio-bridge PRIVATE /W4 /EHsc)
else()
    target_compile_options(studio-bridge PRIVATE -Wall -Wextra -fvisibility=hidden)
endif()

# 2. Sandboxed worker host executable: beryllium-bridge-worker(.exe)
add_executable(beryllium-bridge-worker src/worker_main.cpp)
target_include_directories(beryllium-bridge-worker PRIVATE "${PLUG_INCLUDE_DIR}")
target_link_libraries(beryllium-bridge-worker PRIVATE "${PLUG_IMPORT_LIB}")
if(UNIX AND NOT APPLE)
    target_link_libraries(beryllium-bridge-worker PRIVATE dl pthread)
endif()
if(MSVC)
    target_compile_options(beryllium-bridge-worker PRIVATE /W4 /EHsc)
else()
    target_compile_options(beryllium-bridge-worker PRIVATE -Wall -Wextra)
endif()

# Copy built artifacts next to target/release/beryllium_plug.dll for portable .zip layout
add_custom_command(TARGET studio-bridge POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:studio-bridge>
        "${PLUG_LIB_DIR}/$<TARGET_FILE_NAME:studio-bridge>"
)
add_custom_command(TARGET beryllium-bridge-worker POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:beryllium-bridge-worker>
        "${PLUG_LIB_DIR}/$<TARGET_FILE_NAME:beryllium-bridge-worker>"
)