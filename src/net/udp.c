#include <bastion/net.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

#define MAX_UDP_BINDS 16

static struct {
    bool      used;
    uint16_t  port;
    udp_rx_cb cb;
} g_binds[MAX_UDP_BINDS];

void udp_init(void) {
    memset(g_binds, 0, sizeof(g_binds));
}

int udp_bind(uint16_t port, udp_rx_cb cb) {
    for (int i = 0; i < MAX_UDP_BINDS; i++) {
        if (!g_binds[i].used) {
            g_binds[i].used = true;
            g_binds[i].port = port;
            g_binds[i].cb = cb;
            return 0;
        }
    }
    return -ENOSPC;
}

void udp_unbind(uint16_t port) {
    for (int i = 0; i < MAX_UDP_BINDS; i++) {
        if (g_binds[i].used && g_binds[i].port == port) {
            g_binds[i].used = false;
            g_binds[i].cb = NULL;
        }
    }
}

void udp_rx(const uint8_t *pkt, size_t len, uint32_t src_ip, uint32_t dst_ip) {
    (void)dst_ip;
    if (len < sizeof(udp_hdr_t)) return;
    const udp_hdr_t *u = (const udp_hdr_t *)pkt;
    uint16_t ulen = ntohs(u->len);
    if (ulen < sizeof(udp_hdr_t) || ulen > len) return;

    uint16_t sp = ntohs(u->src_port);
    uint16_t dp = ntohs(u->dst_port);
    const uint8_t *data = pkt + sizeof(udp_hdr_t);
    size_t dlen = (size_t)(ulen - sizeof(udp_hdr_t));

    for (int i = 0; i < MAX_UDP_BINDS; i++) {
        if (g_binds[i].used && g_binds[i].port == dp && g_binds[i].cb) {
            g_binds[i].cb(src_ip, sp, dp, data, dlen);
            return;
        }
    }
}

int udp_tx(uint32_t dst_ip, uint16_t src_port, uint16_t dst_port, const void *data, size_t len) {
    netif_t *nif = net_default_if();
    if (!nif || len > 1472) return -EINVAL;

    uint8_t buf[1480];
    udp_hdr_t *u = (udp_hdr_t *)buf;
    uint16_t tot = (uint16_t)(sizeof(udp_hdr_t) + len);
    u->src_port = htons(src_port);
    u->dst_port = htons(dst_port);
    u->len      = htons(tot);
    u->checksum = 0;
    if (len > 0 && data) memcpy(buf + sizeof(udp_hdr_t), data, len);

    uint16_t csum = inet_pseudo_checksum(nif->ip, dst_ip, IP_PROTO_UDP, buf, tot);
    u->checksum = htons(csum == 0 ? 0xFFFF : csum);
    return ipv4_tx(dst_ip, IP_PROTO_UDP, buf, tot);
}
