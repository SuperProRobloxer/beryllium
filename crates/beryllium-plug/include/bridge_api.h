/*
 * Beryllium Studio Bridge ABI (bridge_api.h)
 * Copyright (C) 2026 Beryllium Contributors (getBe.org)
 *
 * SPDX-License-Identifier: GPL-3.0-only WITH Beryllium-Plugin-Interface-Exception
 *
 * PLUGIN INTERFACE EXCEPTION:
 * Permission is hereby granted to link or implement this C ABI header in independent
 * Studio bridge modules that communicate with Beryllium exclusively through the
 * documented byte-frame plug interface below, without altering the GPL-3.0 license
 * obligations of Beryllium itself.
 */

#ifndef BERYLLIUM_BRIDGE_API_H
#define BERYLLIUM_BRIDGE_API_H

#include "beryllium_plug.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BE_BRIDGE_ABI_VERSION 1u

#if defined(_WIN32)
  #if defined(BE_BRIDGE_EXPORTS)
    #define BE_BRIDGE_EXPORT __declspec(dllexport)
  #else
    #define BE_BRIDGE_EXPORT __declspec(dllimport)
  #endif
#elif defined(__GNUC__) || defined(__clang__)
  #define BE_BRIDGE_EXPORT __attribute__((visibility("default")))
#else
  #define BE_BRIDGE_EXPORT
#endif

/* =========================================================================
 * Standard Beryllium Multiplexed Byte Channels (CompactHeader::channel)
 * ========================================================================= */
typedef enum BeChannel {
    BE_CH_CONTROL    = 0,  /* Handshake, heartbeats, capability mask, manifest reload */
    BE_CH_EXECUTE    = 1,  /* Luau bytecode (LBC) payload -> execution result */
    BE_CH_CONSOLE    = 2,  /* Bridge print/warn/error UTF-8 log lines */
    BE_CH_DEBUGGER   = 3,  /* Breakpoints, stack/local/upvalue inspection */
    BE_CH_REMOTE_SPY = 4,  /* FireServer / InvokeServer telemetry frames */
    BE_CH_GHOST_DIFF = 5,  /* State snapshot diff & revert notifications */
    BE_CH_VFS_BROKER = 6   /* Air-gapped readfile/writefile/request host broker RPC */
} BeChannel;

/* Control opcodes placed in payload[0] on BE_CH_CONTROL frames */
typedef enum BeControlOpcode {
    BE_OP_HELLO           = 1,
    BE_OP_HELLO_ACK       = 2,
    BE_OP_PING            = 3,
    BE_OP_PONG            = 4,
    BE_OP_RELOAD_MANIFEST = 5,
    BE_OP_SET_API_MASK    = 6
} BeControlOpcode;

/* Log levels for BeHostBroker::log_msg */
typedef enum BeBridgeLogLevel {
    BE_LOG_INFO  = 0,
    BE_LOG_WARN  = 1,
    BE_LOG_ERROR = 2
} BeBridgeLogLevel;

/* Extended API capability bits (matches Bridge Inspector toggles) */
typedef enum BeCapabilityBits {
    BE_CAP_HOOKMETAMETHOD = (1ULL << 0),
    BE_CAP_HOOKFUNCTION   = (1ULL << 1),
    BE_CAP_GETGC          = (1ULL << 2),
    BE_CAP_DECOMPILE      = (1ULL << 3),
    BE_CAP_FIRESIGNAL     = (1ULL << 4),
    BE_CAP_DRAWING        = (1ULL << 5),
    BE_CAP_CRYPT          = (1ULL << 6),
    BE_CAP_LZ4            = (1ULL << 7),
    BE_CAP_GETGENV        = (1ULL << 8),
    BE_CAP_REQUEST        = (1ULL << 9)
} BeCapabilityBits;

/* =========================================================================
 * Native Bridge DLL Plugin Contract (studio-bridge.dll / .so / .dylib)
 * ========================================================================= */

typedef struct BeBridgePluginInfo {
    uint32_t    abi_version;   /* Must equal BE_BRIDGE_ABI_VERSION */
    uint32_t    struct_size;   /* Must equal sizeof(BeBridgePluginInfo) */
    const char* name;          /* e.g. "beryllium-studio-bridge" */
    const char* version;       /* e.g. "0.1.0" */
    const char* license_spdx;  /* e.g. "GPL-3.0-only" */
    uint64_t    capabilities;  /* Bitmask of BeCapabilityBits */
    uint8_t     studio_only;   /* Must be 1 (targets local RobloxStudioBeta only) */
    uint8_t     _pad[7];
} BeBridgePluginInfo;

typedef struct BeHostBroker {
    void* host_ctx;
    int32_t (*send_frame)(
        void*          host_ctx,
        uint16_t       channel,
        uint8_t        flags,
        uint16_t       meta,
        const uint8_t* data,
        size_t         len
    );
    void (*log_msg)(void* host_ctx, uint8_t level, const char* utf8_msg);
} BeHostBroker;

/* Required exports for any DLL/SO/DYLIB loaded by the sandboxed bridge worker */
BE_BRIDGE_EXPORT const BeBridgePluginInfo* be_bridge_query_info(void);

BE_BRIDGE_EXPORT int32_t be_bridge_init(
    const BeHostBroker* broker,
    const char*         manifest_path_utf8
);

BE_BRIDGE_EXPORT int32_t be_bridge_on_frame(
    uint16_t       channel,
    uint8_t        flags,
    uint16_t       meta,
    const uint8_t* data,
    size_t         len
);

BE_BRIDGE_EXPORT int32_t be_bridge_tick(void);

BE_BRIDGE_EXPORT void be_bridge_shutdown(void);

/* Function pointer typedefs for dynamic loaders (LoadLibraryW / dlopen) */
typedef const BeBridgePluginInfo* (*BeBridgeQueryInfoFn)(void);
typedef int32_t (*BeBridgeInitFn)(const BeHostBroker* broker, const char* manifest_path_utf8);
typedef int32_t (*BeBridgeOnFrameFn)(uint16_t channel, uint8_t flags, uint16_t meta, const uint8_t* data, size_t len);
typedef int32_t (*BeBridgeTickFn)(void);
typedef void (*BeBridgeShutdownFn)(void);

#ifdef __cplusplus
}
#endif

#endif /* BERYLLIUM_BRIDGE_API_H */