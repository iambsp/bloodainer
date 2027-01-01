#ifndef BA_NET_BACKEND_H
#define BA_NET_BACKEND_H
#include <stdint.h>

// Versioned in-process adapter. The caller owns the returned datagram fd;
// the backend owns its peer, the networking thread and all host listeners.
typedef void *(*ba_net_open_v1)(uint16_t guest_port, uint16_t *host_port, int *fd);
typedef void (*ba_net_close_v1)(void *backend);
#endif
