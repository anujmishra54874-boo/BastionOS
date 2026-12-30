#include <bastion/net.h>
#include <bastion/drivers.h>
#include <bastion/sec.h>
#include <bastion/string.h>

static netif_t g_nif;

uint32_t ip_parse(const char *str) {
    if (!str) return 0;
    uint8_t oct[4];
    int part = 0;
    uint32_t val = 0;
    bool has_digit = false;
    for (const char *p = str; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10 + (uint32_t)(*p - '0');
            if (val > 255) return 0;
            has_digit = true;
        } else if (*p == '.' || *p == '\0') {
            if (!has_digit || part >= 4) return 0;
            oct[part++] = (uint8_t)val;
            val = 0;
            has_digit = false;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (part != 4) return 0;
    uint32_t ip;
    memcpy(&ip, oct, 4);
    return ip;
}

void ip_format(uint32_t ip_net, char *buf, size_t cap) {
    const uint8_t *b = (const uint8_t *)&ip_net;
    snprintf(buf, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

void mac_format(const uint8_t mac[6], char *buf, size_t cap) {
    snprintf(buf, cap, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void net_init(void) {
    memset(&g_nif, 0, sizeof(g_nif));
    strlcpy(g_nif.name, "eth0", sizeof(g_nif.name));
    /* Default QEMU SLiRP / virtual LAN config (configurable via ifconfig) */
    g_nif.ip      = ip_parse("10.0.2.15");
    g_nif.netmask = ip_parse("255.255.255.0");
    g_nif.gateway = ip_parse("10.0.2.2");
    g_nif.dns     = ip_parse("10.0.2.3");

    if (e1000_is_present()) {
        e1000_get_mac(g_nif.mac);
        g_nif.up = true;
    }

    arp_init();
    udp_init();
    tcp_init();
    fw_init();
    ids_init();
    sniff_init();
    llm_init();
}

netif_t *net_default_if(void) {
    return &g_nif;
}

void net_poll(void) {
    e1000_poll();
}

static void populate_meta(pkt_meta_t *m, const uint8_t *frame, size_t len, bool outbound) {
    memset(m, 0, sizeof(*m));
    m->outbound = outbound;
    m->frame = frame;
    m->frame_len = len;
    if (len < ETH_HDR_LEN) return;
    const eth_hdr_t *eth = (const eth_hdr_t *)frame;
    m->ethertype = ntohs(eth->ethertype);
    if (m->ethertype != ETH_TYPE_IPV4) return;
    if (len < ETH_HDR_LEN + sizeof(ipv4_hdr_t)) return;

    const ipv4_hdr_t *ip = (const ipv4_hdr_t *)(frame + ETH_HDR_LEN);
    uint8_t ihl = (uint8_t)((ip->ver_ihl & 0x0F) * 4);
    if (ihl < 20 || len < (size_t)ETH_HDR_LEN + ihl) return;

    m->ip_ihl   = ihl;
    m->ip_proto = ip->proto;
    m->ip_ttl   = ip->ttl;
    m->ip_frag  = ntohs(ip->frag_off);
    m->src_ip   = ip->src_ip;
    m->dst_ip   = ip->dst_ip;

    uint16_t tot = ntohs(ip->total_len);
    if (tot < ihl) return;
    size_t ip_end = ETH_HDR_LEN + MIN((size_t)tot, len - ETH_HDR_LEN);
    size_t l4_off = ETH_HDR_LEN + ihl;
    size_t l4_len = (ip_end > l4_off) ? (ip_end - l4_off) : 0;
    const uint8_t *l4 = frame + l4_off;

    if (ip->proto == IP_PROTO_TCP && l4_len >= sizeof(tcp_hdr_t)) {
        const tcp_hdr_t *th = (const tcp_hdr_t *)l4;
        uint8_t doff = (uint8_t)(((th->data_off >> 4) & 0x0F) * 4);
        m->src_port  = ntohs(th->src_port);
        m->dst_port  = ntohs(th->dst_port);
        m->tcp_flags = th->flags;
        if (doff >= 20 && doff <= l4_len) {
            m->payload = l4 + doff;
            m->payload_len = l4_len - doff;
        }
    } else if (ip->proto == IP_PROTO_UDP && l4_len >= sizeof(udp_hdr_t)) {
        const udp_hdr_t *uh = (const udp_hdr_t *)l4;
        m->src_port = ntohs(uh->src_port);
        m->dst_port = ntohs(uh->dst_port);
        if (l4_len > sizeof(udp_hdr_t)) {
            m->payload = l4 + sizeof(udp_hdr_t);
            m->payload_len = l4_len - sizeof(udp_hdr_t);
        }
    } else if (ip->proto == IP_PROTO_ICMP && l4_len > 0) {
        m->payload = l4;
        m->payload_len = l4_len;
    }
}

void net_rx_frame(const uint8_t *frame, size_t len) {
    if (!frame || len < ETH_HDR_LEN) return;
    g_nif.rx_packets++;
    g_nif.rx_bytes += len;

    pkt_meta_t meta;
    populate_meta(&meta, frame, len, false);

    /* Hook 1: Packet Sniffer sees raw wire frame before filtering */
    sniff_capture_hook(&meta);

    /* Hook 2: Real-time IDS inspects every frame for attacks & payloads */
    if (meta.ethertype == ETH_TYPE_IPV4) {
        ids_inspect(&meta);
        /* Hook 3: Firewall enforces L3/L4 allow/drop rules */
        if (!fw_inspect(&meta)) {
            g_nif.fw_dropped++;
            return;
        }
    }

    const eth_hdr_t *eth = (const eth_hdr_t *)frame;
    if (meta.ethertype == ETH_TYPE_ARP) {
        arp_rx(frame + ETH_HDR_LEN, len - ETH_HDR_LEN, eth->src);
    } else if (meta.ethertype == ETH_TYPE_IPV4) {
        ipv4_rx(frame + ETH_HDR_LEN, len - ETH_HDR_LEN, &meta);
    }
}

int net_tx_eth(const uint8_t dst_mac[6], uint16_t ethertype, const void *payload, size_t len) {
    if (!g_nif.up || !payload || len > ETH_MAX_FRAME - ETH_HDR_LEN) return -EINVAL;

    uint8_t frame[ETH_MAX_FRAME];
    eth_hdr_t *eth = (eth_hdr_t *)frame;
    memcpy(eth->dst, dst_mac, 6);
    memcpy(eth->src, g_nif.mac, 6);
    eth->ethertype = htons(ethertype);
    memcpy(frame + ETH_HDR_LEN, payload, len);
    size_t total = ETH_HDR_LEN + len;
    if (total < 60) {
        memset(frame + total, 0, 60 - total);
        total = 60;
    }

    pkt_meta_t meta;
    populate_meta(&meta, frame, total, true);
    sniff_capture_hook(&meta);

    if (meta.ethertype == ETH_TYPE_IPV4) {
        ids_inspect(&meta);
        if (!fw_inspect(&meta)) {
            g_nif.fw_dropped++;
            return -EPERM;
        }
    }

    int rc = e1000_send(frame, total);
    if (rc > 0) {
        g_nif.tx_packets++;
        g_nif.tx_bytes += total;
    }
    return rc;
}
