#include <bastion/sec.h>
#include <bastion/arch.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static ids_alert_t g_alerts[IDS_MAX_ALERTS];
static int g_alert_head = 0;
static int g_alert_count = 0;
static uint64_t g_next_id = 1;
static uint64_t g_inspected = 0;
static bool g_enabled = true;

/* Simple per-source sliding counters for scan/flood detection */
static struct {
    uint32_t src_ip;
    uint64_t window_ms;
    uint32_t syn_count;
    uint32_t icmp_count;
} g_track[8];

static void record_alert(ids_sev_t sev, uint32_t src, uint32_t dst, uint16_t dport,
                         const char *sig, const char *detail) {
    ids_alert_t *a = &g_alerts[g_alert_head];
    memset(a, 0, sizeof(*a));
    a->id = g_next_id++;
    a->uptime_ms = pit_uptime_ms();
    a->severity = sev;
    a->src_ip = src;
    a->dst_ip = dst;
    a->dst_port = dport;
    strlcpy(a->sig_name, sig, sizeof(a->sig_name));
    strlcpy(a->detail, detail, sizeof(a->detail));

    g_alert_head = (g_alert_head + 1) % IDS_MAX_ALERTS;
    if (g_alert_count < IDS_MAX_ALERTS) g_alert_count++;

    netif_t *nif = net_default_if();
    if (nif) nif->ids_alerts++;

    char sip[20];
    ip_format(src, sip, sizeof(sip));
    audit_log(AUDIT_IDS_ALERT, 0, "[%s] %s src=%s dport=%u: %s",
              ids_sev_name(sev), sig, sip, dport, detail);
}

void ids_init(void) {
    memset(g_alerts, 0, sizeof(g_alerts));
    memset(g_track, 0, sizeof(g_track));
    g_alert_head = 0;
    g_alert_count = 0;
    g_next_id = 1;
    g_inspected = 0;
    g_enabled = true;
}

void ids_set_enabled(bool enabled) { g_enabled = enabled; }
bool ids_is_enabled(void) { return g_enabled; }
int ids_alert_count(void) { return g_alert_count; }
uint64_t ids_packets_inspected(void) { return g_inspected; }

void ids_clear_alerts(void) {
    g_alert_head = 0;
    g_alert_count = 0;
}

const ids_alert_t *ids_get_alert(int idx) {
    if (idx < 0 || idx >= g_alert_count) return NULL;
    int start = (g_alert_count < IDS_MAX_ALERTS) ? 0 : g_alert_head;
    return &g_alerts[(start + idx) % IDS_MAX_ALERTS];
}

const char *ids_sev_name(ids_sev_t s) {
    switch (s) {
        case IDS_LOW:  return "LOW";
        case IDS_MED:  return "MED";
        case IDS_HIGH: return "HIGH";
        case IDS_CRIT: return "CRIT";
        default:       return "INFO";
    }
}

void ids_raise_arp_spoof(uint32_t ip, const uint8_t old_mac[6], const uint8_t new_mac[6]) {
    if (!g_enabled) return;
    char om[20], nm[20];
    mac_format(old_mac, om, sizeof(om));
    mac_format(new_mac, nm, sizeof(nm));
    char detail[72];
    snprintf(detail, sizeof(detail), "MAC changed %s -> %s", om, nm);
    record_alert(IDS_CRIT, ip, 0, 0, "SID:1003 ARP-SPOOF", detail);
}

static int get_tracker(uint32_t ip, uint64_t now) {
    for (int i = 0; i < 8; i++) {
        if (g_track[i].src_ip == ip) {
            if (now - g_track[i].window_ms > 3000) {
                g_track[i].window_ms = now;
                g_track[i].syn_count = 0;
                g_track[i].icmp_count = 0;
            }
            return i;
        }
    }
    int slot = 0;
    uint64_t oldest = g_track[0].window_ms;
    for (int i = 1; i < 8; i++) {
        if (g_track[i].window_ms < oldest) {
            oldest = g_track[i].window_ms;
            slot = i;
        }
    }
    g_track[slot].src_ip = ip;
    g_track[slot].window_ms = now;
    g_track[slot].syn_count = 0;
    g_track[slot].icmp_count = 0;
    return slot;
}

static bool buf_contains_ci(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || len < nlen) return false;
    for (size_t i = 0; i + nlen <= len; i++) {
        size_t j = 0;
        while (j < nlen && tolower(buf[i + j]) == tolower((uint8_t)needle[j])) j++;
        if (j == nlen) return true;
    }
    return false;
}

void ids_inspect(const pkt_meta_t *m) {
    if (!g_enabled || !m) return;
    g_inspected++;
    uint64_t now = pit_uptime_ms();

    /* SID:1005 Land attack (src IP == dst IP) */
    if (m->src_ip != 0 && m->src_ip == m->dst_ip) {
        record_alert(IDS_HIGH, m->src_ip, m->dst_ip, m->dst_port,
                     "SID:1005 LAND-ATTACK", "Identical source and destination IP");
    }

    int ti = get_tracker(m->src_ip, now);

    if (m->ip_proto == IP_PROTO_TCP) {
        uint8_t f = m->tcp_flags;
        /* SID:1002 Stealth scans */
        if (f == 0) {
            record_alert(IDS_HIGH, m->src_ip, m->dst_ip, m->dst_port,
                         "SID:1002 TCP-NULL-SCAN", "TCP segment with zero flags");
        } else if ((f & (TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG)) ==
                   (TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG)) {
            record_alert(IDS_HIGH, m->src_ip, m->dst_ip, m->dst_port,
                         "SID:1002 TCP-XMAS-SCAN", "FIN+PSH+URG stealth probe");
        } else if (f == TCP_FLAG_FIN) {
            record_alert(IDS_MED, m->src_ip, m->dst_ip, m->dst_port,
                         "SID:1002 TCP-FIN-SCAN", "Standalone FIN probe");
        }

        /* SID:1001 SYN scan rate check */
        if ((f & TCP_FLAG_SYN) && !(f & TCP_FLAG_ACK)) {
            g_track[ti].syn_count++;
            if (g_track[ti].syn_count == 12) {
                record_alert(IDS_MED, m->src_ip, m->dst_ip, m->dst_port,
                             "SID:1001 SYN-SCAN", "High-rate SYN probes (>=12/3s)");
            }
        }
    } else if (m->ip_proto == IP_PROTO_ICMP && m->payload_len >= 1) {
        if (m->payload[0] == 8) { /* Echo request */
            g_track[ti].icmp_count++;
            if (g_track[ti].icmp_count == 20) {
                record_alert(IDS_MED, m->src_ip, m->dst_ip, 0,
                             "SID:1004 ICMP-FLOOD", "High-rate ICMP echo (>=20/3s)");
            }
        }
    }

    /* Payload DPI signatures */
    if (m->payload && m->payload_len > 0) {
        size_t plen = MIN(m->payload_len, (size_t)512);
        if (buf_contains_ci(m->payload, plen, "Authorization: Basic ") ||
            buf_contains_ci(m->payload, plen, "PASS ")) {
            record_alert(IDS_MED, m->src_ip, m->dst_ip, m->dst_port,
                         "SID:1006 CLEARTEXT-CRED", "Possible plaintext credential in flight");
        }
        if (buf_contains_ci(m->payload, plen, "UNION SELECT") ||
            buf_contains_ci(m->payload, plen, "' OR '1'='1") ||
            buf_contains_ci(m->payload, plen, "<script>")) {
            record_alert(IDS_HIGH, m->src_ip, m->dst_ip, m->dst_port,
                         "SID:1007 WEB-EXPLOIT", "SQLi or XSS signature detected");
        }
        /* SID:1008 x86 NOP sled (12+ consecutive 0x90) */
        int nops = 0;
        for (size_t i = 0; i < plen; i++) {
            if (m->payload[i] == 0x90) {
                if (++nops >= 12) {
                    record_alert(IDS_CRIT, m->src_ip, m->dst_ip, m->dst_port,
                                 "SID:1008 NOP-SLED", "x86 0x90 shellcode sled signature");
                    break;
                }
            } else {
                nops = 0;
            }
        }
    }
}
