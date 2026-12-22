#ifndef BERYLLIUM_PLUG_H
#define BERYLLIUM_PLUG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct BePlug BePlug;

typedef enum BeStatus {
    BE_OK                    = 0,
    BE_WOULD_BLOCK           = 1,
    BE_CLOSED                = 2,
    BE_INVALID_ARG           = -1,
    BE_BUFFER_TOO_SMALL      = -2,
    BE_FRAME_TOO_LARGE       = -3,
    BE_UNSUPPORTED_TRANSPORT = -4,
    BE_MALFORMED_FRAME       = -5,
    BE_TRUST_DENIED          = -6,
    BE_IO_ERROR              = -7,
    BE_TIMED_OUT             = -8,
    BE_INTERNAL_PANIC        = -99
} BeStatus;

typedef struct BePlugOptions {
    uint8_t  frame_mode;          /* 0 = Raw bytes, 1 = 8-byte CompactHeader */
    uint8_t  enable_lz4;          /* 0 = disabled, non-zero = enabled */
    uint8_t  _reserved[2];
    uint32_t lz4_threshold_bytes; /* 0 = default (256) */
    uint32_t max_frame_bytes;     /* 0 = default (16 MiB) */
    uint32_t shm_capacity;        /* 0 = default (1 MiB) */
    uint32_t channel_capacity;    /* 0 = default (512) */
    uint8_t  auto_reaccept;       /* non-zero = keep accepting new peers */
    uint8_t  _pad[3];
} BePlugOptions;

typedef struct BePlugStats {
    uint64_t rx_frames;
    uint64_t tx_frames;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t dropped_frames;
    uint8_t  connected;
    uint8_t  closed;
    uint8_t  _pad[6];
} BePlugStats;

typedef void (*BeRxCallback)(
    void*          user_data,
    uint16_t       channel,
    uint8_t        flags,
    uint16_t       meta,
    const uint8_t* data,
    size_t         len
);

/* Custom community transport vtable */
typedef struct BeTransportVTable {
    void* user_data;
    int32_t (*send_fn)(void* user_data, const uint8_t* data, size_t len);
    int32_t (*recv_fn)(void* user_data, uint8_t* out_buf, size_t out_cap, size_t* out_len, uint32_t timeout_ms);
    void (*shutdown_fn)(void* user_data);
    void (*destroy_fn)(void* user_data);
} BeTransportVTable;

BePlugOptions be_plug_default_options(void);

int32_t be_plug_open(
    const char*          uri,
    const BePlugOptions* opts,
    BePlug**             out_plug
);

int32_t be_plug_open_custom(
    const char*              label,
    const BeTransportVTable* vtable,
    const BePlugOptions*     opts,
    BePlug**                 out_plug
);

int32_t be_plug_send(BePlug* plug, const uint8_t* data, size_t len);

int32_t be_plug_send_ex(
    BePlug*        plug,
    uint16_t       channel,
    uint8_t        flags,
    uint16_t       meta,
    const uint8_t* data,
    size_t         len
);

int32_t be_plug_poll(
    BePlug*  plug,
    uint8_t* out_buf,
    size_t   out_cap,
    size_t*  out_len,
    uint32_t timeout_ms
);

int32_t be_plug_poll_ex(
    BePlug*   plug,
    uint16_t* out_channel,
    uint8_t*  out_flags,
    uint16_t* out_meta,
    uint8_t*  out_buf,
    size_t    out_cap,
    size_t*   out_len,
    uint32_t  timeout_ms
);

int32_t be_plug_set_rx_callback(
    BePlug*      plug,
    BeRxCallback cb,
    void*        user_data
);

int32_t be_plug_stats(const BePlug* plug, BePlugStats* out_stats);
int32_t be_plug_is_connected(const BePlug* plug);
void    be_plug_destroy(BePlug* plug);
const char* be_plug_status_message(int32_t status);

#ifdef __cplusplus
}
#endif

#endif /* BERYLLIUM_PLUG_H */