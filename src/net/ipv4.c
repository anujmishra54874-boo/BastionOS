#include <bastion/net.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

static uint16_t g_ip_id = 1;

uint32_t ipv4_next_hop(uint32_t dst_ip) {
    netif_t *nif = net_default_if();
    if (!nif) return dst_ip;
    if ((dst_ip & nif->netmask) == (nif->ip & nif->netmask)) {
        return dst_ip;
    }
    return nif->gateway;
}

void ipv4_rx(const uint8_t *pkt, size_t len, const pkt_meta_t *meta) {
    (void)meta;
    if (len < sizeof(ipv4_hdr_t)) return;
    const ipv4_hdr_t *ip = (const ipv4_hdr_t *)pkt;
    if ((ip->ver_ihl >> 4) != 4) return;
    uint8_t ihl = (uint8_t)((ip->ver_ihl & 0x0F) * 4);
    if (ihl < 20 || len < ihl) return;

    uint16_t tot = ntohs(ip->total_len);
    if (tot < ihl || tot > len) return;

    /* Verify IPv4 header checksum (fail-closed against corrupted/forged frames) */
    if (inet_checksum(pkt, ihl) != 0) return;

    netif_t *nif = net_default_if();
    if (!nif) return;
    if (ip->dst_ip != nif->ip && ip->dst_ip != 0xFFFFFFFFU) return;

    const uint8_t *l4 = pkt + ihl;
    size_t l4_len = (size_t)(tot - ihl);

    switch (ip->proto) {
        case IP_PROTO_ICMP: icmp_rx(l4, l4_len, ip->src_ip, ip->dst_ip, ip->ttl); break;
        case IP_PROTO_UDP:  udp_rx(l4, l4_len, ip->src_ip, ip->dst_ip); break;
        case IP_PROTO_TCP:  tcp_rx(l4, l4_len, ip->src_ip, ip->dst_ip); break;
        default: break;
    }
}

int ipv4_tx(uint32_t dst_ip, uint8_t proto, const void *payload, size_t len) {
    netif_t *nif = net_default_if();
    if (!nif || !nif->up || len > 1480) return -EINVAL;

    uint32_t nh = ipv4_next_hop(dst_ip);
    uint8_t dst_mac[6];
    if (dst_ip == 0xFFFFFFFFU) {
        memset(dst_mac, 0xFF, 6);
    } else if (!arp_resolve(nh, dst_mac, 1500)) {
        return -ETIMEDOUT;
    }

    uint8_t buf[1500];
    ipv4_hdr_t *ip = (ipv4_hdr_t *)buf;
    ip->ver_ihl   = 0x45;
    ip->tos       = 0;
    ip->total_len = htons((uint16_t)(sizeof(ipv4_hdr_t) + len));
    ip->id        = htons(g_ip_id++);
    ip->frag_off  = htons(0x4000); /* DF bit */
    ip->ttl       = 64;
    ip->proto     = proto;
    ip->checksum  = 0;
    ip->src_ip    = nif->ip;
    ip->dst_ip    = dst_ip;
    ip->checksum  = htons(inet_checksum(ip, sizeof(ipv4_hdr_t)));

    memcpy(buf + sizeof(ipv4_hdr_t), payload, len);
    return net_tx_eth(dst_mac, ETH_TYPE_IPV4, buf, sizeof(ipv4_hdr_t) + len);
}
