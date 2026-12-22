#define BE_BRIDGE_EXPORTS 1
#include "bridge_api.h"

#include "bridge_api.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr uint64_t ALL_DEFAULT_CAPS =
    BE_CAP_HOOKMETAMETHOD |
    BE_CAP_HOOKFUNCTION |
    BE_CAP_GETGC |
    BE_CAP_DECOMPILE |
    BE_CAP_FIRESIGNAL |
    BE_CAP_DRAWING |
    BE_CAP_CRYPT |
    BE_CAP_LZ4 |
    BE_CAP_GETGENV |
    BE_CAP_REQUEST;

const BeBridgePluginInfo kPluginInfo = {
    BE_BRIDGE_ABI_VERSION,
    static_cast<uint32_t>(sizeof(BeBridgePluginInfo)),
    "beryllium-studio-bridge",
    "0.1.0",
    "GPL-3.0-only",
    ALL_DEFAULT_CAPS,
    1, /* studio_only = true (RobloxStudioBeta only) */
    {0, 0, 0, 0, 0, 0, 0}
};

struct BridgeState {
    std::mutex mutex;
    BeHostBroker broker{};
    bool initialized = false;
    std::string manifest_path;
    std::string manifest_contents;
    std::atomic<uint64_t> active_api_mask{ALL_DEFAULT_CAPS};
    uint64_t executed_payloads = 0;
};

BridgeState g_state;

void broker_log(uint8_t level, const std::string& msg) {
    if (g_state.broker.log_msg != nullptr) {
        g_state.broker.log_msg(g_state.broker.host_ctx, level, msg.c_str());
    }
}

int32_t broker_send(
    uint16_t channel,
    uint8_t flags,
    uint16_t meta,
    const uint8_t* data,
    size_t len
) {
    if (g_state.broker.send_frame == nullptr) {
        return BE_INVALID_ARG;
    }
    return g_state.broker.send_frame(g_state.broker.host_ctx, channel, flags, meta, data, len);
}

void send_console_text(uint16_t meta, const std::string& text) {
    broker_send(
        BE_CH_CONSOLE,
        0,
        meta,
        reinterpret_cast<const uint8_t*>(text.data()),
        text.size()
    );
}

bool load_manifest_locked() {
    if (g_state.manifest_path.empty()) {
        return false;
    }
    std::ifstream ifs(g_state.manifest_path, std::ios::in | std::ios::binary);
    if (!ifs.is_open()) {
        return false;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    g_state.manifest_contents = ss.str();

    // Hard scope guard: refuse any manifest attempting to enable live player client targets.
    if (g_state.manifest_contents.find("allow_player_client = true") != std::string::npos ||
        g_state.manifest_contents.find("RobloxPlayerBeta") != std::string::npos) {
        broker_log(BE_LOG_ERROR, "Manifest rejected: Beryllium strictly forbids RobloxPlayerBeta targets.");
        return false;
    }
    return true;
}

void send_hello_packet() {
    std::vector<uint8_t> pkt(1 + 4 + 8, 0);
    pkt[0] = static_cast<uint8_t>(BE_OP_HELLO);
    const uint32_t abi = BE_BRIDGE_ABI_VERSION;
    const uint64_t caps = g_state.active_api_mask.load(std::memory_order_relaxed);
    std::memcpy(&pkt[1], &abi, sizeof(abi));
    std::memcpy(&pkt[5], &caps, sizeof(caps));
    broker_send(BE_CH_CONTROL, 0, 0, pkt.data(), pkt.size());
}

void handle_control_frame(uint16_t meta, const uint8_t* data, size_t len) {
    if (len == 0 || data == nullptr) {
        return;
    }
    const uint8_t opcode = data[0];
    switch (opcode) {
        case BE_OP_HELLO_ACK: {
            broker_log(BE_LOG_INFO, "Handshake acknowledged by Beryllium host.");
            break;
        }
        case BE_OP_PING: {
            std::vector<uint8_t> pong(data, data + len);
            pong[0] = static_cast<uint8_t>(BE_OP_PONG);
            broker_send(BE_CH_CONTROL, 0, meta, pong.data(), pong.size());
            break;
        }
        case BE_OP_RELOAD_MANIFEST: {
            std::lock_guard<std::mutex> lock(g_state.mutex);
            if (load_manifest_locked()) {
                send_console_text(meta, "[studio-bridge] Hot-reloaded bridge.manifest.toml");
            } else {
                send_console_text(meta, "[studio-bridge] Manifest reload failed or rejected");
            }
            break;
        }
        case BE_OP_SET_API_MASK: {
            if (len >= 9) {
                uint64_t next_mask = 0;
                std::memcpy(&next_mask, &data[1], sizeof(next_mask));
                g_state.active_api_mask.store(next_mask, std::memory_order_release);
                send_console_text(meta, "[studio-bridge] Updated active capability bitmask");
            }
            break;
        }
        default:
            break;
    }
}

void handle_execute_frame(uint16_t meta, const uint8_t* data, size_t len) {
    if (len == 0 || data == nullptr) {
        send_console_text(meta, "[studio-bridge] Empty execute payload ignored");
        return;
    }

    uint64_t seq = 0;
    {
        std::lock_guard<std::mutex> lock(g_state.mutex);
        seq = ++g_state.executed_payloads;
    }

    // Luau bytecode (LBC) begins with version byte (3..=14).
    const uint8_t first_byte = data[0];
    std::ostringstream oss;
    oss << "[studio-bridge] Queued execute frame #" << seq
        << " (" << len << " bytes, head=0x"
        << std::hex << static_cast<unsigned int>(first_byte) << std::dec
        << ", meta=" << meta << ") for local RobloxStudioBeta session.";
    send_console_text(meta, oss.str());
}

} // namespace

extern "C" {

BE_BRIDGE_EXPORT const BeBridgePluginInfo* be_bridge_query_info(void) {
    return &kPluginInfo;
}

BE_BRIDGE_EXPORT int32_t be_bridge_init(
    const BeHostBroker* broker,
    const char* manifest_path_utf8
) {
    try {
        if (broker == nullptr || broker->send_frame == nullptr) {
            return BE_INVALID_ARG;
        }
        std::lock_guard<std::mutex> lock(g_state.mutex);
        g_state.broker = *broker;
        g_state.manifest_path = (manifest_path_utf8 != nullptr) ? manifest_path_utf8 : "";
        if (!g_state.manifest_path.empty()) {
            load_manifest_locked();
        }
        g_state.initialized = true;
        broker_log(BE_LOG_INFO, "studio-bridge initialized (Studio-only GPL-3.0 mode).");
        send_hello_packet();
        return BE_OK;
    } catch (...) {
        return BE_INTERNAL_PANIC;
    }
}

BE_BRIDGE_EXPORT int32_t be_bridge_on_frame(
    uint16_t channel,
    uint8_t flags,
    uint16_t meta,
    const uint8_t* data,
    size_t len
) {
    try {
        (void)flags;
        if (!g_state.initialized) {
            return BE_INVALID_ARG;
        }
        switch (channel) {
            case BE_CH_CONTROL:
                handle_control_frame(meta, data, len);
                break;
            case BE_CH_EXECUTE:
                handle_execute_frame(meta, data, len);
                break;
            default: {
                std::ostringstream oss;
                oss << "[studio-bridge] Received " << len
                    << " bytes on channel " << channel << " (meta=" << meta << ")";
                send_console_text(meta, oss.str());
                break;
            }
        }
        return BE_OK;
    } catch (...) {
        return BE_INTERNAL_PANIC;
    }
}

BE_BRIDGE_EXPORT int32_t be_bridge_tick(void) {
    return g_state.initialized ? BE_OK : BE_INVALID_ARG;
}

BE_BRIDGE_EXPORT void be_bridge_shutdown(void) {
    try {
        std::lock_guard<std::mutex> lock(g_state.mutex);
        g_state.initialized = false;
        g_state.broker = BeHostBroker{};
        g_state.manifest_contents.clear();
    } catch (...) {
    }
}

} // extern "C"