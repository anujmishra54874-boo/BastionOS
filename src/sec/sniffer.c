#include <bastion/sec.h>
#include <bastion/arch.h>
#include <bastion/drivers.h>
#include <bastion/fs.h>
#include <bastion/mm.h>
#include <bastion/string.h>

static sniff_pkt_t g_pkts[SNIFF_MAX_PKTS];
static int g_head = 0;
static int g_count = 0;
static bool g_active = false;
static uint8_t g_filter_proto = 0;
static uint16_t g_filter_port = 0;

void sniff_init(void) {
    memset(g_pkts, 0, sizeof(g_pkts));
    g_head = 0;
    g_count = 0;
    g_active = false;
    g_filter_proto = 0;
    g_filter_port = 0;
}

void sniff_set_active(bool active, uint8_t proto_filter, uint16_t port_filter) {
    g_active = active;
    g_filter_proto = proto_filter;
    g_filter_port = port_filter;
    e1000_set_promisc(active);
}

bool sniff_is_active(void) { return g_active; }
void sniff_clear(void) { g_head = 0; g_count = 0; }
int sniff_count(void) { return g_count; }

const sniff_pkt_t *sniff_get(int idx) {
    if (idx < 0 || idx >= g_count) return NULL;
    int start = (g_count < SNIFF_MAX_PKTS) ? 0 : g_head;
    return &g_pkts[(start + idx) % SNIFF_MAX_PKTS];
}

void sniff_capture_hook(const pkt_meta_t *m) {
    if (!g_active || !m || !m->frame || m->frame_len == 0) return;
    if (g_filter_proto && m->ip_proto != g_filter_proto) return;
    if (g_filter_port && m->src_port != g_filter_port && m->dst_port != g_filter_port) return;

    sniff_pkt_t *sp = &g_pkts[g_head];
    sp->uptime_ms = pit_uptime_ms();
    sp->orig_len = (uint16_t)m->frame_len;
    sp->cap_len = (uint16_t)MIN(m->frame_len, sizeof(sp->data));
    sp->outbound = m->outbound;
    memcpy(sp->data, m->frame, sp->cap_len);

    g_head = (g_head + 1) % SNIFF_MAX_PKTS;
    if (g_count < SNIFF_MAX_PKTS) g_count++;
}

/* Standard libpcap binary export (readable directly in Wireshark / tcpdump!) */
typedef struct PACKED {
    uint32_t magic;
    uint16_t ver_major;
    uint16_t ver_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network; /* 1 = Ethernet */
} pcap_global_hdr_t;

typedef struct PACKED {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_pkt_hdr_t;

int sniff_export_pcap(const char *vfs_path) {
    size_t max_sz = sizeof(pcap_global_hdr_t) +
                    (size_t)g_count * (sizeof(pcap_pkt_hdr_t) + 256);
    uint8_t *buf = (uint8_t *)kmalloc(max_sz);
    if (!buf) return -ENOMEM;

    pcap_global_hdr_t gh;
    gh.magic = 0xA1B2C3D4U;
    gh.ver_major = 2;
    gh.ver_minor = 4;
    gh.thiszone = 0;
    gh.sigfigs = 0;
    gh.snaplen = 256;
    gh.network = 1;

    size_t off = 0;
    memcpy(buf + off, &gh, sizeof(gh));
    off += sizeof(gh);

    for (int i = 0; i < g_count; i++) {
        const sniff_pkt_t *p = sniff_get(i);
        if (!p) continue;
        pcap_pkt_hdr_t ph;
        ph.ts_sec = (uint32_t)(p->uptime_ms / 1000);
        ph.ts_usec = (uint32_t)((p->uptime_ms % 1000) * 1000);
        ph.incl_len = p->cap_len;
        ph.orig_len = p->orig_len;
        memcpy(buf + off, &ph, sizeof(ph));
        off += sizeof(ph);
        memcpy(buf + off, p->data, p->cap_len);
        off += p->cap_len;
    }

    ssize_t w = vfs_write_file(vfs_path, buf, off, false);
    kfree(buf);
    return (w < 0) ? (int)w : (int)off;
}
