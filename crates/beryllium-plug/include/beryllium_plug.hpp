#ifndef BERYLLIUM_PLUG_HPP
#define BERYLLIUM_PLUG_HPP

#include "beryllium_plug.h"
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace beryllium {

class Plug {
public:
    Plug() noexcept = default;
    ~Plug() { reset(); }

    Plug(const Plug&) = delete;
    Plug& operator=(const Plug&) = delete;

    Plug(Plug&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Plug& operator=(Plug&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    static int32_t open(const char* uri, Plug& out, const BePlugOptions* opts = nullptr) noexcept {
        BePlug* raw = nullptr;
        const int32_t rc = be_plug_open(uri, opts, &raw);
        if (rc == BE_OK) {
            out.reset(raw);
        }
        return rc;
    }

    static int32_t open_custom(
        const char* label,
        const BeTransportVTable& vtable,
        Plug& out,
        const BePlugOptions* opts = nullptr
    ) noexcept {
        BePlug* raw = nullptr;
        const int32_t rc = be_plug_open_custom(label, &vtable, opts, &raw);
        if (rc == BE_OK) {
            out.reset(raw);
        }
        return rc;
    }

    int32_t send(const uint8_t* data, size_t len) noexcept {
        return be_plug_send(handle_, data, len);
    }

    int32_t send(const std::vector<uint8_t>& bytes) noexcept {
        return be_plug_send(handle_, bytes.data(), bytes.size());
    }

    int32_t send_ex(
        uint16_t channel,
        uint8_t flags,
        uint16_t meta,
        const uint8_t* data,
        size_t len
    ) noexcept {
        return be_plug_send_ex(handle_, channel, flags, meta, data, len);
    }

    int32_t poll(uint8_t* out_buf, size_t out_cap, size_t& out_len, uint32_t timeout_ms = 0) noexcept {
        return be_plug_poll(handle_, out_buf, out_cap, &out_len, timeout_ms);
    }

    int32_t set_rx_callback(BeRxCallback cb, void* user_data) noexcept {
        return be_plug_set_rx_callback(handle_, cb, user_data);
    }

    bool is_connected() const noexcept {
        return handle_ != nullptr && be_plug_is_connected(handle_) == 1;
    }

    bool stats(BePlugStats& out) const noexcept {
        return handle_ != nullptr && be_plug_stats(handle_, &out) == BE_OK;
    }

    explicit operator bool() const noexcept { return handle_ != nullptr; }
    BePlug* raw() const noexcept { return handle_; }

    void reset(BePlug* next = nullptr) noexcept {
        if (handle_ != nullptr) {
            be_plug_destroy(handle_);
        }
        handle_ = next;
    }

private:
    BePlug* handle_ = nullptr;
};

} // namespace beryllium

#endif /* BERYLLIUM_PLUG_HPP */