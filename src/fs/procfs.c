#include <bastion/fs.h>
#include <bastion/mm.h>
#include <bastion/arch.h>
#include <bastion/kernel.h>
#include <bastion/net.h>
#include <bastion/sec.h>
#include <bastion/string.h>

static ssize_t copy_slice(void *dst, size_t offset, size_t len, const char *text) {
    size_t tlen = strlen(text);
    if (offset >= tlen) return 0;
    size_t n = MIN(tlen - offset, len);
    memcpy(dst, text + offset, n);
    return (ssize_t)n;
}

static ssize_t proc_version_read(vfs_node_t *node, size_t off, void *buf, size_t len) {
    (void)node;
    char tmp[192];
    snprintf(tmp, sizeof(tmp),
             "BastionOS version %s (%s) x86_64 — 100%% from-scratch C11+NASM kernel\n",
             BASTION_VERSION_STR, BASTION_CODENAME);
    return copy_slice(buf, off, len, tmp);
}

static ssize_t proc_cpuinfo_read(vfs_node_t *node, size_t off, void *buf, size_t len) {
    (void)node;
    const cpu_info_t *c = cpu_get_info();
    char tmp[512];
    snprintf(tmp, sizeof(tmp),
             "vendor      : %s\n"
             "model       : %s\n"
             "phys_bits   : %u\n"
             "features    : nx=%d wp=%d smep=%d smap=%d umip=%d syscall=%d rdrand=%d rdseed=%d\n",
             c->vendor, c->brand, c->max_phys_bits,
             c->nx_enabled, c->wp_enabled, c->smep_enabled, c->smap_enabled,
             c->umip_enabled, c->has_syscall, c->has_rdrand, c->has_rdseed);
    return copy_slice(buf, off, len, tmp);
}

static ssize_t proc_meminfo_read(vfs_node_t *node, size_t off, void *buf, size_t len) {
    (void)node;
    pmm_stats_t ps;
    heap_stats_t hs;
    pmm_get_stats(&ps);
    heap_get_stats(&hs);
    char tmp[512];
    snprintf(tmp, sizeof(tmp),
             "MemTotal    : %llu KiB\n"
             "MemFree     : %llu KiB\n"
             "MemUsed     : %llu KiB\n"
             "ZeroedFree  : %llu frames\n"
             "HeapTotal   : %llu KiB\n"
             "HeapUsed    : %llu bytes\n"
             "HeapFree    : %llu bytes\n"
             "HeapCorrupt : %llu\n"
             "DblFreeBlk  : %llu\n",
             (unsigned long long)(ps.total_bytes / 1024),
             (unsigned long long)(ps.free_bytes / 1024),
             (unsigned long long)((ps.used_frames * PAGE_SIZE) / 1024),
             (unsigned long long)ps.zeroed_on_free,
             (unsigned long long)(hs.heap_size / 1024),
             (unsigned long long)hs.used_bytes,
             (unsigned long long)hs.free_bytes,
             (unsigned long long)hs.corruption_detected,
             (unsigned long long)hs.double_free_blocked);
    return copy_slice(buf, off, len, tmp);
}

static ssize_t proc_uptime_read(vfs_node_t *node, size_t off, void *buf, size_t len) {
    (void)node;
    uint64_t ms = pit_uptime_ms();
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%llu.%03llu seconds\n",
             (unsigned long long)(ms / 1000), (unsigned long long)(ms % 1000));
    return copy_slice(buf, off, len, tmp);
}

static ssize_t proc_security_read(vfs_node_t *node, size_t off, void *buf, size_t len) {
    (void)node;
    uint64_t tv = 0, dv = 0;
    bool wx = vmm_check_kernel_wx(&tv, &dv);
    uint64_t bad_blk = 0;
    bool heap_ok = heap_verify_integrity(&bad_blk);
    uint64_t checked = 0, bad_seq = 0;
    bool audit_ok = audit_verify_chain(&checked, &bad_seq);
    uint64_t fwa = 0, fwd = 0;
    fw_get_stats(&fwa, &fwd);
    char tmp[512];
    snprintf(tmp, sizeof(tmp),
             "kernel_wx   : %s (text_viol=%llu data_exec=%llu)\n"
             "heap_guard  : %s (bad_blocks=%llu)\n"
             "audit_chain : %s (checked=%llu bad_seq=%llu)\n"
             "firewall    : %s (allowed=%llu dropped=%llu)\n"
             "ids         : %s (inspected=%llu alerts=%d)\n",
             wx ? "ENFORCED" : "VIOLATION", (unsigned long long)tv, (unsigned long long)dv,
             heap_ok ? "INTACT" : "CORRUPT", (unsigned long long)bad_blk,
             audit_ok ? "VALID" : "TAMPERED", (unsigned long long)checked, (unsigned long long)bad_seq,
             fw_is_enabled() ? "ACTIVE" : "DISABLED", (unsigned long long)fwa, (unsigned long long)fwd,
             ids_is_enabled() ? "ACTIVE" : "DISABLED", (unsigned long long)ids_packets_inspected(), ids_alert_count());
    return copy_slice(buf, off, len, tmp);
}

static ssize_t proc_net_read(vfs_node_t *node, size_t off, void *buf, size_t len) {
    (void)node;
    netif_t *n = net_default_if();
    char ip[20] = "0.0.0.0", gw[20] = "0.0.0.0", mac[20] = "00:00:00:00:00:00";
    if (n) {
        ip_format(n->ip, ip, sizeof(ip));
        ip_format(n->gateway, gw, sizeof(gw));
        mac_format(n->mac, mac, sizeof(mac));
    }
    char tmp[256];
    snprintf(tmp, sizeof(tmp),
             "iface=%s mac=%s ip=%s gw=%s up=%d rx=%llu tx=%llu fw_drop=%llu ids=%llu\n",
             n ? n->name : "none", mac, ip, gw, n ? (int)n->up : 0,
             (unsigned long long)(n ? n->rx_packets : 0),
             (unsigned long long)(n ? n->tx_packets : 0),
             (unsigned long long)(n ? n->fw_dropped : 0),
             (unsigned long long)(n ? n->ids_alerts : 0));
    return copy_slice(buf, off, len, tmp);
}

static void add_proc(const char *path, vfs_read_fn cb) {
    vfs_node_t *n = vfs_create_file(path, 0444, 0, 0);
    if (n) {
        n->type = VFS_PROC;
        n->immutable = true;
        n->read_cb = cb;
    }
}

void procfs_init(void) {
    vfs_create_dir("/proc", 0555, 0, 0);
    add_proc("/proc/version",  proc_version_read);
    add_proc("/proc/cpuinfo",  proc_cpuinfo_read);
    add_proc("/proc/meminfo",  proc_meminfo_read);
    add_proc("/proc/uptime",   proc_uptime_read);
    add_proc("/proc/security", proc_security_read);
    add_proc("/proc/net",      proc_net_read);
}
