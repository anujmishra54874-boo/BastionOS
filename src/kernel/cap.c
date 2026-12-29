#include <bastion/sec.h>
#include <bastion/string.h>

static const struct { uint64_t bit; const char *name; } cap_table[] = {
    { CAP_NET_RAW,     "CAP_NET_RAW" },
    { CAP_NET_ADMIN,   "CAP_NET_ADMIN" },
    { CAP_SYS_ADMIN,   "CAP_SYS_ADMIN" },
    { CAP_FS_ADMIN,    "CAP_FS_ADMIN" },
    { CAP_AUDIT_READ,  "CAP_AUDIT_READ" },
    { CAP_AUDIT_ADMIN, "CAP_AUDIT_ADMIN" },
    { CAP_IDS_ADMIN,   "CAP_IDS_ADMIN" },
    { CAP_EXEC_USER,   "CAP_EXEC_USER" },
    { CAP_CRYPTO_KEY,  "CAP_CRYPTO_KEY" },
    { CAP_NET_SCAN,    "CAP_NET_SCAN" }
};

const char *cap_name(uint64_t bit) {
    for (size_t i = 0; i < ARRAY_LEN(cap_table); i++) {
        if (cap_table[i].bit == bit) return cap_table[i].name;
    }
    return "CAP_UNKNOWN";
}

void cap_format(uint64_t mask, char *buf, size_t size) {
    buf[0] = '\0';
    bool first = true;
    for (size_t i = 0; i < ARRAY_LEN(cap_table); i++) {
        if (mask & cap_table[i].bit) {
            if (!first) strlcat(buf, " ", size);
            strlcat(buf, cap_table[i].name, size);
            first = false;
        }
    }
    if (first) strlcpy(buf, "(none)", size);
}

bool cap_check(uint64_t held, uint64_t needed, const char *action) {
    if ((held & needed) == needed) return true;
    audit_log(AUDIT_CAP_DENY, auth_current_uid(),
              "Denied %s (missing %s)", action ? action : "op", cap_name(needed & ~held));
    return false;
}
