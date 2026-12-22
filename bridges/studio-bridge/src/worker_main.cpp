#include "beryllium_plug.hpp"
#include "bridge_api.h"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#if defined(_WIN32)
  #include <windows.h>
#else
  #include <dlfcn.h>
#endif

namespace {

std::atomic<bool> g_stop{false};

void signal_handler(int) {
    g_stop.store(true, std::memory_order_release);
}

struct SharedLib {
#if defined(_WIN32)
    HMODULE handle = nullptr;
#else
    void* handle = nullptr;
#endif

    ~SharedLib() {
        close();
    }

    bool open(const std::string& path) {
#if defined(_WIN32)
        const int wide_len = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
        if (wide_len <= 0) {
            return false;
        }
        std::wstring wide(static_cast<size_t>(wide_len), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, wide.data(), wide_len);
        handle = LoadLibraryW(wide.c_str());
#else
        handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
        return handle != nullptr;
    }

    template <typename Fn>
    Fn sym(const char* name) const {
#if defined(_WIN32)
        return reinterpret_cast<Fn>(GetProcAddress(handle, name));
#else
        return reinterpret_cast<Fn>(dlsym(handle, name));
#endif
    }

    void close() {
        if (handle != nullptr) {
#if defined(_WIN32)
            FreeLibrary(handle);
#else
            dlclose(handle);
#endif
            handle = nullptr;
        }
    }
};

struct WorkerHostCtx {
    beryllium::Plug* plug = nullptr;
};

int32_t host_send_frame(
    void* host_ctx,
    uint16_t channel,
    uint8_t flags,
    uint16_t meta,
    const uint8_t* data,
    size_t len
) {
    auto* ctx = static_cast<WorkerHostCtx*>(host_ctx);
    if (ctx == nullptr || ctx->plug == nullptr) {
        return BE_INVALID_ARG;
    }
    return ctx->plug->send_ex(channel, flags, meta, data, len);
}

void host_log_msg(void*, uint8_t level, const char* utf8_msg) {
    const char* tag = (level == BE_LOG_ERROR) ? "ERR" : (level == BE_LOG_WARN ? "WARN" : "INFO");
    std::cerr << "[worker][" << tag << "] " << (utf8_msg ? utf8_msg : "") << '\n';
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    std::string plug_uri = "pipe+connect://beryllium_studio";
    std::string dll_path =
#if defined(_WIN32)
        "studio-bridge.dll";
#elif defined(__APPLE__)
        "libstudio-bridge.dylib";
#else
        "libstudio-bridge.so";
#endif
    std::string manifest_path = "bridges/bridge.manifest.toml";

    for (int i = 1; i + 1 < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--plug-uri") {
            plug_uri = argv[++i];
        } else if (arg == "--dll-path") {
            dll_path = argv[++i];
        } else if (arg == "--manifest") {
            manifest_path = argv[++i];
        } else if (arg == "--sha256") {
            ++i; // verified upstream by BridgeHub
        }
    }

    SharedLib lib;
    if (!lib.open(dll_path)) {
        std::cerr << "[worker] Failed to load bridge library: " << dll_path << '\n';
        return 1;
    }

    auto query_fn = lib.sym<BeBridgeQueryInfoFn>("be_bridge_query_info");
    auto init_fn = lib.sym<BeBridgeInitFn>("be_bridge_init");
    auto frame_fn = lib.sym<BeBridgeOnFrameFn>("be_bridge_on_frame");
    auto tick_fn = lib.sym<BeBridgeTickFn>("be_bridge_tick");
    auto shutdown_fn = lib.sym<BeBridgeShutdownFn>("be_bridge_shutdown");

    if (!query_fn || !init_fn || !frame_fn || !tick_fn || !shutdown_fn) {
        std::cerr << "[worker] Bridge DLL missing required bridge_api.h exports.\n";
        return 2;
    }

    const BeBridgePluginInfo* info = query_fn();
    if (!info || info->abi_version != BE_BRIDGE_ABI_VERSION || info->studio_only != 1) {
        std::cerr << "[worker] Bridge ABI mismatch or non-Studio bridge rejected.\n";
        return 3;
    }

    beryllium::Plug plug;
    const int32_t open_rc = beryllium::Plug::open(plug_uri.c_str(), plug);
    if (open_rc != BE_OK) {
        std::cerr << "[worker] Failed to open plug '" << plug_uri
                  << "': " << be_plug_status_message(open_rc) << '\n';
        return 4;
    }

    WorkerHostCtx host_ctx{&plug};
    const BeHostBroker broker{&host_ctx, &host_send_frame, &host_log_msg};
    if (init_fn(&broker, manifest_path.c_str()) != BE_OK) {
        std::cerr << "[worker] be_bridge_init failed.\n";
        return 5;
    }

    std::vector<uint8_t> rx_buf(64 * 1024);
    while (!g_stop.load(std::memory_order_acquire)) {
        uint16_t ch = 0;
        uint8_t flags = 0;
        uint16_t meta = 0;
        size_t rx_len = 0;

        const int32_t rc = be_plug_poll_ex(
            plug.raw(),
            &ch,
            &flags,
            &meta,
            rx_buf.data(),
            rx_buf.size(),
            &rx_len,
            25
        );

        if (rc == BE_OK) {
            frame_fn(ch, flags, meta, rx_buf.data(), rx_len);
        } else if (rc == BE_BUFFER_TOO_SMALL && rx_len <= 16u * 1024u * 1024u) {
            rx_buf.resize(rx_len);
        } else if (rc == BE_CLOSED) {
            break;
        }
        tick_fn();
    }

    shutdown_fn();
    return 0;
}