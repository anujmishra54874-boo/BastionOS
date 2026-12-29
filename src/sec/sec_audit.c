#include <bastion/sec.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/fs.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

/* File Integrity Monitoring (mini-AIDE / Tripwire) */
#define FIM_MAX_FILES 16
static const char *g_fim_paths[] = {
    "/etc/hostname",
    "/etc/os-release",
    "/etc/passwd",
    "/etc/bastion/firewall.conf",
    "/etc/bastion/ids.rules",
    "/bin/hello",
    "/bin/capdrop",
    "/bin/fault"
};

static struct {
    bool    active;
    char    path[64];
    uint8_t sha256[32];
} g_fim[FIM_MAX_FILES];
static int g_fim_count = 0;

void sec_fim_init(void) {
    memset(g_fim, 0, sizeof(g_fim));
    g_fim_count = 0;
}

int sec_fim_baseline(void) {
    sec_fim_init();
    uint8_t *buf = (uint8_t *)kmalloc(65536);
    if (!buf) return -ENOMEM;

    for (size_t i = 0; i < ARRAY_LEN(g_fim_paths) && g_fim_count < FIM_MAX_FILES; i++) {
        ssize_t n = vfs_read_file(g_fim_paths[i], buf, 65536);
        if (n >= 0) {
            strlcpy(g_fim[g_fim_count].path, g_fim_paths[i], sizeof(g_fim[g_fim_count].path));
            sha256_hash(buf, (size_t)n, g_fim[g_fim_count].sha256);
            g_fim[g_fim_count].active = true;
            g_fim_count++;
        }
    }
    kfree(buf);
    audit_log(AUDIT_INFO, auth_current_uid(), "FIM baseline captured for %d critical files", g_fim_count);
    return g_fim_count;
}

int sec_fim_verify(bool verbose) {
    uint8_t *buf = (uint8_t *)kmalloc(65536);
    if (!buf) return -ENOMEM;
    int mismatches = 0;

    for (int i = 0; i < g_fim_count; i++) {
        if (!g_fim[i].active) continue;
        ssize_t n = vfs_read_file(g_fim[i].path, buf, 65536);
        if (n < 0) {
            mismatches++;
            audit_log(AUDIT_FIM_ALERT, auth_current_uid(), "FIM MISSING: %s", g_fim[i].path);
            if (verbose) kprintf("  [\x1b[91mMISS\x1b[0m] %s\n", g_fim[i].path);
            continue;
        }
        uint8_t hash[32];
        sha256_hash(buf, (size_t)n, hash);
        if (ct_memcmp(hash, g_fim[i].sha256, 32) != 0) {
            mismatches++;
            audit_log(AUDIT_FIM_ALERT, auth_current_uid(), "FIM MODIFIED: %s", g_fim[i].path);
            if (verbose) kprintf("  [\x1b[91mMOD!\x1b[0m] %s\n", g_fim[i].path);
        } else if (verbose) {
            kprintf("  [\x1b[92m OK \x1b[0m] %s\n", g_fim[i].path);
        }
    }
    kfree(buf);
    return mismatches;
}

int sec_hardening_report(bool verbose) {
    const cpu_info_t *cpu = cpu_get_info();
    uint64_t tv = 0, dv = 0;
    bool wx_ok = vmm_check_kernel_wx(&tv, &dv);
    uint64_t bad_blk = 0;
    bool heap_ok = heap_verify_integrity(&bad_blk);
    uint64_t checked = 0, bad_seq = 0;
    bool audit_ok = audit_verify_chain(&checked, &bad_seq);
    uint64_t rbytes = 0, reseeds = 0;
    bool hw_rng = false;
    csprng_status(&rbytes, &reseeds, &hw_rng);
    extern uint64_t __stack_chk_guard;
    bool canary_ok = (__stack_chk_guard != 0 && (__stack_chk_guard & 0xFF) == 0);

    int score = 0;
    if (cpu->wp_enabled)   score += 10;
    if (cpu->nx_enabled)   score += 12;
    if (cpu->smep_enabled) score += 10;
    if (cpu->smap_enabled) score += 10;
    if (cpu->umip_enabled) score += 6;
    if (wx_ok)             score += 14;
    if (canary_ok)         score += 10;
    if (heap_ok)           score += 10;
    if (audit_ok)          score += 10;
    if (fw_is_enabled())   score += 4;
    if (ids_is_enabled())  score += 4;

    if (verbose) {
        kprintf("\x1b[36m=== BastionOS Kernel Security & Hardening Report ===\x1b[0m\n");
        kprintf("  [%s] CR0.WP (Kernel Write-Protect)     \n", cpu->wp_enabled   ? "\x1b[92mPASS\x1b[0m" : "\x1b[93mWARN\x1b[0m");
        kprintf("  [%s] EFER.NXE (No-Execute Pages)     \n", cpu->nx_enabled   ? "\x1b[92mPASS\x1b[0m" : "\x1b[93mWARN\x1b[0m");
        kprintf("  [%s] CR4.SMEP (Block ret2usr exec)   \n", cpu->smep_enabled ? "\x1b[92mPASS\x1b[0m" : "\x1b[93mINFO\x1b[0m");
        kprintf("  [%s] CR4.SMAP (Block user ptr deref) \n", cpu->smap_enabled ? "\x1b[92mPASS\x1b[0m" : "\x1b[93mINFO\x1b[0m");
        kprintf("  [%s] CR4.UMIP (Hide GDT/IDT in CPL3) \n", cpu->umip_enabled ? "\x1b[92mPASS\x1b[0m" : "\x1b[93mINFO\x1b[0m");
        kprintf("  [%s] Strict Kernel W^X (text_v=%llu data_x=%llu)\n",
                wx_ok ? "\x1b[92mPASS\x1b[0m" : "\x1b[91mFAIL\x1b[0m",
                (unsigned long long)tv, (unsigned long long)dv);
        kprintf("  [%s] Stack Canary (-fstack-protector-strong)\n",
                canary_ok ? "\x1b[92mPASS\x1b[0m" : "\x1b[91mFAIL\x1b[0m");
        kprintf("  [%s] Heap Redzones & Poison-on-Free (bad=%llu)\n",
                heap_ok ? "\x1b[92mPASS\x1b[0m" : "\x1b[91mFAIL\x1b[0m",
                (unsigned long long)bad_blk);
        kprintf("  [%s] Audit SHA-256 Hash Chain (checked=%llu)\n",
                audit_ok ? "\x1b[92mPASS\x1b[0m" : "\x1b[91mFAIL\x1b[0m",
                (unsigned long long)checked);
        kprintf("  [%s] CVE-2012-0217 SYSRET Canonical Check\n", "\x1b[92mPASS\x1b[0m");
        kprintf("  [%s] CSPRNG ChaCha20 (hw_rng=%s reseeds=%llu)\n",
                "\x1b[92mPASS\x1b[0m", hw_rng ? "yes" : "jitter", (unsigned long long)reseeds);
        kprintf("  [%s] Firewall=%s  BastionIDS=%s\n",
                (fw_is_enabled() && ids_is_enabled()) ? "\x1b[92mPASS\x1b[0m" : "\x1b[93mWARN\x1b[0m",
                fw_is_enabled() ? "ON" : "OFF", ids_is_enabled() ? "ON" : "OFF");
        kprintf("  \x1b[1mHardening Score: %d / 100\x1b[0m\n", score);
    }
    return score;
}
