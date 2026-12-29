#include <bastion/net.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static volatile bool     g_wait_active = false;
static volatile uint16_t g_wait_id = 0;
static volatile uint16_t g_wait_seq = 0;
static volatile bool     g_got_reply = false;
static uint32_t          g_reply_ip = 0;
static uint8_t           g_reply_ttl = 0;

void icmp_rx(const uint8_t *pkt, size_t len, uint32_t src_ip, uint32_t dst_ip, uint8_t ttl) {
    (void)dst_ip;
    if (len < sizeof(icmp_hdr_t)) return;
    const icmp_hdr_t *ic = (const icmp_hdr_t *)pkt;

    if (ic->type == 8 && ic->code == 0) {
        /* Echo Request -> send Echo Reply */
        if (len > 1480) return;
        uint8_t rep[1480];
        memcpy(rep, pkt, len);
        icmp_hdr_t *ric = (icmp_hdr_t *)rep;
        ric->type = 0;
        ric->checksum = 0;
        ric->checksum = htons(inet_checksum(rep, len));
        ipv4_tx(src_ip, IP_PROTO_ICMP, rep, len);
    } else if (ic->type == 0 && g_wait_active) {
        if (ntohs(ic->id) == g_wait_id && ntohs(ic->seq) == g_wait_seq) {
            g_reply_ip = src_ip;
            g_reply_ttl = ttl;
            g_got_reply = true;
        }
    }
}

bool icmp_ping(uint32_t dst_ip, uint16_t seq, uint32_t timeout_ms, ping_result_t *res) {
    uint8_t pkt[sizeof(icmp_hdr_t) + 32];
    icmp_hdr_t *ic = (icmp_hdr_t *)pkt;
    ic->type = 8;
    ic->code = 0;
    ic->checksum = 0;
    ic->id = htons(0xBA57);
    ic->seq = htons(seq);
    const char *pad = "BastionOS-ICMP-Probe-Payload-00!";
    memcpy(pkt + sizeof(icmp_hdr_t), pad, 32);
    ic->checksum = htons(inet_checksum(pkt, sizeof(pkt)));

    g_wait_id = 0xBA57;
    g_wait_seq = seq;
    g_got_reply = false;
    g_wait_active = true;

    /* Resolve ARP first so reported RTT reflects ICMP round-trip, not cold ARP lookup */
    uint8_t mac_tmp[6];
    uint32_t nh = ipv4_next_hop(dst_ip);
    if (!arp_resolve(nh, mac_tmp, timeout_ms)) {
        g_wait_active = false;
        return false;
    }

    uint64_t t0 = pit_uptime_ms();
    int rc = ipv4_tx(dst_ip, IP_PROTO_ICMP, pkt, sizeof(pkt));
    if (rc < 0) {
        g_wait_active = false;
        return false;
    }

    uint64_t deadline = t0 + timeout_ms;
    while (pit_uptime_ms() < deadline) {
        net_poll();
        if (g_got_reply) {
            uint64_t rtt = pit_uptime_ms() - t0;
            g_wait_active = false;
            if (res) {
                res->replied = true;
                res->from_ip = g_reply_ip;
                res->seq = seq;
                res->ttl = g_reply_ttl;
                res->rtt_ms = (uint32_t)rtt;
            }
            return true;
        }
        pit_sleep_ms(1);
    }

    g_wait_active = false;
    return false;
}
