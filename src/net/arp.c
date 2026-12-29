#include <bastion/net.h>
#include <bastion/arch.h>
#include <bastion/drivers.h>
#include <bastion/sec.h>
#include <bastion/string.h>

static arp_entry_t g_cache[ARP_MAX_ENTRIES];

void arp_init(void) {
    memset(g_cache, 0, sizeof(g_cache));
}

static void arp_update(uint32_t ip, const uint8_t mac[6]) {
    if (ip == 0) return;
    int free_idx = -1;
    uint64_t oldest_ms = 0xFFFFFFFFFFFFFFFFULL;
    int oldest_idx = 0;

    for (int i = 0; i < ARP_MAX_ENTRIES; i++) {
        if (g_cache[i].valid) {
            if (g_cache[i].ip == ip) {
                /* ARP Spoofing / MAC-change detection integrated with BastionIDS */
                if (memcmp(g_cache[i].mac, mac, 6) != 0) {
                    ids_raise_arp_spoof(ip, g_cache[i].mac, mac);
                }
                memcpy(g_cache[i].mac, mac, 6);
                g_cache[i].last_seen_ms = pit_uptime_ms();
                return;
            }
            if (g_cache[i].last_seen_ms < oldest_ms) {
                oldest_ms = g_cache[i].last_seen_ms;
                oldest_idx = i;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    int slot = (free_idx >= 0) ? free_idx : oldest_idx;
    g_cache[slot].ip = ip;
    memcpy(g_cache[slot].mac, mac, 6);
    g_cache[slot].last_seen_ms = pit_uptime_ms();
    g_cache[slot].valid = true;
}

bool arp_lookup(uint32_t ip, uint8_t mac_out[6]) {
    for (int i = 0; i < ARP_MAX_ENTRIES; i++) {
        if (g_cache[i].valid && g_cache[i].ip == ip) {
            memcpy(mac_out, g_cache[i].mac, 6);
            return true;
        }
    }
    return false;
}

void arp_send_request(uint32_t target_ip) {
    netif_t *nif = net_default_if();
    if (!nif || !nif->up) return;

    arp_hdr_t req;
    req.htype = htons(1);
    req.ptype = htons(ETH_TYPE_IPV4);
    req.hlen  = 6;
    req.plen  = 4;
    req.oper  = htons(1);
    memcpy(req.sha, nif->mac, 6);
    req.spa = nif->ip;
    memset(req.tha, 0, 6);
    req.tpa = target_ip;

    const uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    net_tx_eth(bcast, ETH_TYPE_ARP, &req, sizeof(req));
}

void arp_rx(const uint8_t *pkt, size_t len, const uint8_t src_mac[6]) {
    (void)src_mac;
    if (len < sizeof(arp_hdr_t)) return;
    const arp_hdr_t *arp = (const arp_hdr_t *)pkt;
    if (ntohs(arp->htype) != 1 || ntohs(arp->ptype) != ETH_TYPE_IPV4) return;
    if (arp->hlen != 6 || arp->plen != 4) return;

    uint16_t op = ntohs(arp->oper);
    arp_update(arp->spa, arp->sha);

    netif_t *nif = net_default_if();
    if (op == 1 && nif && arp->tpa == nif->ip) {
        arp_hdr_t rep;
        rep.htype = htons(1);
        rep.ptype = htons(ETH_TYPE_IPV4);
        rep.hlen  = 6;
        rep.plen  = 4;
        rep.oper  = htons(2);
        memcpy(rep.sha, nif->mac, 6);
        rep.spa = nif->ip;
        memcpy(rep.tha, arp->sha, 6);
        rep.tpa = arp->spa;
        net_tx_eth(arp->sha, ETH_TYPE_ARP, &rep, sizeof(rep));
    }
}

bool arp_resolve(uint32_t ip, uint8_t mac_out[6], uint32_t timeout_ms) {
    if (arp_lookup(ip, mac_out)) return true;
    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    uint64_t next_tx = 0;

    while (pit_uptime_ms() < deadline) {
        uint64_t now = pit_uptime_ms();
        if (now >= next_tx) {
            arp_send_request(ip);
            next_tx = now + 200;
        }
        net_poll();
        if (arp_lookup(ip, mac_out)) return true;
        pit_sleep_ms(2);
    }
    return false;
}

const arp_entry_t *arp_table(int *count_out) {
    if (count_out) *count_out = ARP_MAX_ENTRIES;
    return g_cache;
}
