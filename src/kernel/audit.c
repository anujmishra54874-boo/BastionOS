#include <bastion/sec.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static audit_entry_t g_entries[AUDIT_MAX_ENTRIES];
static uint64_t g_count = 0;
static uint64_t g_next_seq = 1;
static uint8_t  g_last_hash[32];

static void compute_entry_hash(const audit_entry_t *e, uint8_t out[32]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, e->prev_hash, 32);
    sha256_update(&ctx, &e->seq, sizeof(e->seq));
    sha256_update(&ctx, &e->uptime_ms, sizeof(e->uptime_ms));
    sha256_update(&ctx, &e->epoch, sizeof(e->epoch));
    sha256_update(&ctx, &e->uid, sizeof(e->uid));
    uint32_t t = (uint32_t)e->type;
    sha256_update(&ctx, &t, sizeof(t));
    sha256_update(&ctx, e->message, strlen(e->message));
    sha256_final(&ctx, out);
}

void audit_init(void) {
    memset(g_entries, 0, sizeof(g_entries));
    memset(g_last_hash, 0, sizeof(g_last_hash)); /* Genesis hash = 0^256 */
    g_count = 0;
    g_next_seq = 1;
    audit_log(AUDIT_INFO, 0, "BastionOS tamper-evident SHA-256 audit chain initialized");
}

void audit_log(audit_type_t type, uid_t uid, const char *fmt, ...) {
    char msg[112];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    uint64_t flags = irq_save();
    uint64_t slot = g_count % AUDIT_MAX_ENTRIES;
    audit_entry_t *e = &g_entries[slot];
    memset(e, 0, sizeof(*e));
    e->seq = g_next_seq++;
    e->uptime_ms = pit_uptime_ms();
    e->epoch = rtc_unix_epoch();
    e->uid = uid;
    e->type = type;
    strlcpy(e->message, msg, sizeof(e->message));
    memcpy(e->prev_hash, g_last_hash, 32);
    compute_entry_hash(e, e->entry_hash);
    memcpy(g_last_hash, e->entry_hash, 32);
    g_count++;
    irq_restore(flags);
}

bool audit_verify_chain(uint64_t *checked_out, uint64_t *bad_seq_out) {
    uint64_t n = (g_count < AUDIT_MAX_ENTRIES) ? g_count : AUDIT_MAX_ENTRIES;
    uint64_t start = (g_count < AUDIT_MAX_ENTRIES) ? 0 : (g_count % AUDIT_MAX_ENTRIES);
    uint8_t prev[32];
    bool have_prev = (g_count <= AUDIT_MAX_ENTRIES);
    if (have_prev) memset(prev, 0, 32);

    uint64_t checked = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t slot = (start + i) % AUDIT_MAX_ENTRIES;
        const audit_entry_t *e = &g_entries[slot];
        if (have_prev && ct_memcmp(e->prev_hash, prev, 32) != 0) {
            if (checked_out) *checked_out = checked;
            if (bad_seq_out) *bad_seq_out = e->seq;
            return false;
        }
        uint8_t expected[32];
        compute_entry_hash(e, expected);
        if (ct_memcmp(expected, e->entry_hash, 32) != 0) {
            if (checked_out) *checked_out = checked;
            if (bad_seq_out) *bad_seq_out = e->seq;
            return false;
        }
        memcpy(prev, e->entry_hash, 32);
        have_prev = true;
        checked++;
    }
    if (checked_out) *checked_out = checked;
    if (bad_seq_out) *bad_seq_out = 0;
    return true;
}

uint64_t audit_count(void) {
    return (g_count < AUDIT_MAX_ENTRIES) ? g_count : AUDIT_MAX_ENTRIES;
}

const audit_entry_t *audit_get_entry(uint64_t idx) {
    uint64_t n = audit_count();
    if (idx >= n) return NULL;
    uint64_t start = (g_count < AUDIT_MAX_ENTRIES) ? 0 : (g_count % AUDIT_MAX_ENTRIES);
    return &g_entries[(start + idx) % AUDIT_MAX_ENTRIES];
}

const char *audit_type_name(audit_type_t t) {
    switch (t) {
        case AUDIT_INFO:         return "INFO";
        case AUDIT_AUTH_OK:      return "AUTH_OK";
        case AUDIT_AUTH_FAIL:    return "AUTH_FAIL";
        case AUDIT_CAP_DENY:     return "CAP_DENY";
        case AUDIT_SYSCALL_DENY: return "SYS_DENY";
        case AUDIT_FW_DROP:      return "FW_DROP";
        case AUDIT_IDS_ALERT:    return "IDS_ALERT";
        case AUDIT_FS_SEC:       return "FS_SEC";
        case AUDIT_USER_FAULT:   return "USR_FAULT";
        case AUDIT_CRYPTO:       return "CRYPTO";
        case AUDIT_FIM_ALERT:    return "FIM_ALERT";
        default:                 return "UNKNOWN";
    }
}

void audit_debug_tamper_test(uint64_t idx) {
    uint64_t n = audit_count();
    if (idx >= n) return;
    uint64_t start = (g_count < AUDIT_MAX_ENTRIES) ? 0 : (g_count % AUDIT_MAX_ENTRIES);
    audit_entry_t *e = &g_entries[(start + idx) % AUDIT_MAX_ENTRIES];
    if (e->message[0]) e->message[0] ^= 0x01;
}
