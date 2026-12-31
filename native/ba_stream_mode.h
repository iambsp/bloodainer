#ifndef BA_STREAM_MODE_H
#define BA_STREAM_MODE_H

/*
 * Bloodainer exec/attach stream framing dialect constants.
 *
 *   BA_STREAM_MODE_RAW        : Raw unframed byte stream (Docker TTY or Libpod raw).
 *                               Content-Type: application/vnd.docker.raw-stream
 *   BA_STREAM_MODE_DOCKER_MUX : Docker 8-byte multiplexed frames
 *                               [stream_type:u8, 0, 0, 0, length:u32be, payload].
 *                               Content-Type: application/vnd.docker.multiplexed-stream
 *   BA_STREAM_MODE_LIBPOD_MUX : Reserved for Libpod multiplexed negotiation.
 */
#define BA_STREAM_MODE_RAW         0
#define BA_STREAM_MODE_DOCKER_MUX  1
#define BA_STREAM_MODE_LIBPOD_MUX  2

static inline int ba_exec_stream_mode(int is_libpod, int is_tty) {
    if (is_tty || is_libpod) {
        return BA_STREAM_MODE_RAW;
    }
    return BA_STREAM_MODE_DOCKER_MUX;
}

static inline const char *ba_stream_content_type(int mode) {
    switch (mode) {
        case BA_STREAM_MODE_DOCKER_MUX:
            return "application/vnd.docker.multiplexed-stream";
        case BA_STREAM_MODE_RAW:
        case BA_STREAM_MODE_LIBPOD_MUX:
        default:
            return "application/vnd.docker.raw-stream";
    }
}

#endif /* BA_STREAM_MODE_H */
