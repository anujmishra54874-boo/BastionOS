#include <bastion/net.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

typedef struct PACKED {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} dns_hdr_t;

static volatile bool g_dns_done = false;
static uint16_t g_dns_id = 0;
static uint32_t g_dns_result = 0;

static size_t skip_dns_name(const uint8_t *msg, size_t len, size_t off) {
    size_t guard = 0;
    while (off < len && guard++ < 64) {
        uint8_t l = msg[off];
        if (l == 0) return off + 1;
        if ((l & 0xC0) == 0xC0) {
            return (off + 2 <= len) ? (off + 2) : len;
        }
        off += (size_t)l + 1;
    }
    return len;
}

static void dns_rx_cb(uint32_t src_ip, uint16_t src_port, uint16_t dst_port,
                      const uint8_t *data, size_t len) {
    (void)src_ip; (void)src_port; (void)dst_port;
    if (len < sizeof(dns_hdr_t)) return;
    const dns_hdr_t *h = (const dns_hdr_t *)data;
    if (ntohs(h->id) != g_dns_id) return;
    uint16_t ancount = ntohs(h->ancount);
    uint16_t qdcount = ntohs(h->qdcount);
    size_t off = sizeof(dns_hdr_t);

    for (uint16_t q = 0; q < qdcount; q++) {
        off = skip_dns_name(data, len, off);
        if (off + 4 > len) return;
        off += 4;
    }
    for (uint16_t a = 0; a < ancount; a++) {
        off = skip_dns_name(data, len, off);
        if (off + 10 > len) return;
        uint16_t rtype = (uint16_t)(((uint16_t)data[off] << 8) | data[off + 1]);
        uint16_t rclass = (uint16_t)(((uint16_t)data[off + 2] << 8) | data[off + 3]);
        uint16_t rdlen = (uint16_t)(((uint16_t)data[off + 8] << 8) | data[off + 9]);
        off += 10;
        if (off + rdlen > len) return;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            memcpy(&g_dns_result, data + off, 4);
            g_dns_done = true;
            return;
        }
        off += rdlen;
    }
}

bool dns_resolve(const char *hostname, uint32_t *ip_out, uint32_t timeout_ms) {
    if (!hostname || !ip_out) return false;
    uint32_t literal = ip_parse(hostname);
    if (literal != 0) {
        *ip_out = literal;
        return true;
    }
    netif_t *nif = net_default_if();
    if (!nif || !nif->up || nif->dns == 0) return false;

    uint8_t pkt[256];
    memset(pkt, 0, sizeof(pkt));
    dns_hdr_t *h = (dns_hdr_t *)pkt;
    g_dns_id = (uint16_t)(csprng_u64() & 0xFFFF);
    h->id = htons(g_dns_id);
    h->flags = htons(0x0100); /* Recursion desired */
    h->qdcount = htons(1);

    size_t off = sizeof(dns_hdr_t);
    const char *p = hostname;
    while (*p && off < 220) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63 || off + l + 2 >= sizeof(pkt)) return false;
        pkt[off++] = (uint8_t)l;
        memcpy(pkt + off, p, l);
        off += l;
        if (!dot) break;
        p = dot + 1;
    }
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; /* QTYPE = A */
    pkt[off++] = 0; pkt[off++] = 1; /* QCLASS = IN */

    uint16_t sport = (uint16_t)(49152 + (csprng_u64() % 10000));
    g_dns_done = false;
    g_dns_result = 0;
    udp_bind(sport, dns_rx_cb);

    if (udp_tx(nif->dns, sport, 53, pkt, off) < 0) {
        udp_unbind(sport);
        return false;
    }

    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    while (pit_uptime_ms() < deadline) {
        net_poll();
        if (g_dns_done) {
            udp_unbind(sport);
            *ip_out = g_dns_result;
            return true;
        }
        pit_sleep_ms(2);
    }
    udp_unbind(sport);
    return false;
}
