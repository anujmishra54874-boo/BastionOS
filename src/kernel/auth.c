#include <bastion/sec.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static user_account_t g_users[MAX_USERS];
static int g_current_idx = 0; /* Starts as guest/login until authenticated */

#define DEFAULT_PBKDF2_ITERS 500

static void create_user(int idx, uid_t uid, gid_t gid, const char *name,
                        const char *home, const char *role,
                        const char *password, uint64_t caps) {
    user_account_t *u = &g_users[idx];
    memset(u, 0, sizeof(*u));
    u->used = true;
    u->uid = uid;
    u->gid = gid;
    strlcpy(u->username, name, sizeof(u->username));
    strlcpy(u->home, home, sizeof(u->home));
    strlcpy(u->role, role, sizeof(u->role));
    u->caps = caps;
    u->pbkdf2_iters = DEFAULT_PBKDF2_ITERS;
    csprng_bytes(u->salt, sizeof(u->salt));
    pbkdf2_sha256(password, strlen(password), u->salt, sizeof(u->salt),
                  u->pbkdf2_iters, u->pw_hash, sizeof(u->pw_hash));
}

void auth_init(void) {
    memset(g_users, 0, sizeof(g_users));
    /* Default BastionOS Live accounts (salted PBKDF2-HMAC-SHA256 hashed at boot!) */
    create_user(0, 0,    0,    "root",    "/root",         "superadmin", "bastion-root", CAP_ALL);
    create_user(1, 1000, 1000, "secops",  "/home/secops",  "operator",   "bastion",
                CAP_NET_RAW | CAP_NET_ADMIN | CAP_AUDIT_READ | CAP_IDS_ADMIN |
                CAP_EXEC_USER | CAP_CRYPTO_KEY | CAP_NET_SCAN);
    create_user(2, 1001, 1001, "analyst", "/home/analyst", "analyst",    "analyst",
                CAP_NET_RAW | CAP_AUDIT_READ | CAP_EXEC_USER | CAP_CRYPTO_KEY);
    create_user(3, 1002, 1002, "guest",   "/home/guest",   "restricted", "guest", 0);

    g_current_idx = -1; /* Require login (or cmdline autologin) */
}

const user_account_t *auth_find(const char *username) {
    if (!username) return NULL;
    for (int i = 0; i < MAX_USERS; i++) {
        if (g_users[i].used && strcmp(g_users[i].username, username) == 0) {
            return &g_users[i];
        }
    }
    return NULL;
}

const user_account_t *auth_find_uid(uid_t uid) {
    for (int i = 0; i < MAX_USERS; i++) {
        if (g_users[i].used && g_users[i].uid == uid) {
            return &g_users[i];
        }
    }
    return NULL;
}

static int find_idx(const char *username) {
    if (!username) return -1;
    for (int i = 0; i < MAX_USERS; i++) {
        if (g_users[i].used && strcmp(g_users[i].username, username) == 0) {
            return i;
        }
    }
    return -1;
}

bool auth_verify_password(const char *username, const char *password, char *err_buf, size_t err_cap) {
    int idx = find_idx(username);
    if (idx < 0 || !password) {
        /* Perform dummy PBKDF2 to equalize timing (anti-user-enumeration) */
        uint8_t dummy_salt[16] = {0};
        uint8_t dummy_hash[32];
        pbkdf2_sha256(password ? password : "", password ? strlen(password) : 0,
                      dummy_salt, sizeof(dummy_salt), DEFAULT_PBKDF2_ITERS,
                      dummy_hash, sizeof(dummy_hash));
        secure_zero(dummy_hash, sizeof(dummy_hash));
        audit_log(AUDIT_AUTH_FAIL, 9999, "Login failed for unknown user '%s'", username ? username : "?");
        if (err_buf) strlcpy(err_buf, "Invalid username or password", err_cap);
        return false;
    }

    user_account_t *u = &g_users[idx];
    uint64_t now = pit_uptime_ms();
    if (u->lock_until_ms > now) {
        uint64_t left_s = (u->lock_until_ms - now + 999) / 1000;
        audit_log(AUDIT_AUTH_FAIL, u->uid, "Account '%s' locked (%llus left)", u->username, (unsigned long long)left_s);
        if (err_buf) snprintf(err_buf, err_cap, "Account temporarily locked (%llus)", (unsigned long long)left_s);
        return false;
    }

    uint8_t computed[32];
    pbkdf2_sha256(password, strlen(password), u->salt, sizeof(u->salt),
                  u->pbkdf2_iters, computed, sizeof(computed));
    int diff = ct_memcmp(computed, u->pw_hash, sizeof(computed));
    secure_zero(computed, sizeof(computed));

    if (diff != 0) {
        u->fail_count++;
        if (u->fail_count >= 5) {
            u->lock_until_ms = now + 30000ULL; /* 30s brute-force lockout */
            u->fail_count = 0;
            audit_log(AUDIT_AUTH_FAIL, u->uid, "Brute-force lockout triggered for '%s'", u->username);
            if (err_buf) strlcpy(err_buf, "Too many failed attempts; account locked 30s", err_cap);
        } else {
            audit_log(AUDIT_AUTH_FAIL, u->uid, "Bad password for '%s' (attempt %u/5)", u->username, u->fail_count);
            if (err_buf) strlcpy(err_buf, "Invalid username or password", err_cap);
        }
        return false;
    }

    u->fail_count = 0;
    u->lock_until_ms = 0;
    audit_log(AUDIT_AUTH_OK, u->uid, "Authenticated user '%s' (role=%s)", u->username, u->role);
    return true;
}

bool auth_change_password(uid_t actor_uid, const char *username, const char *new_pw) {
    if (!new_pw || strlen(new_pw) < 6) return false;
    int idx = find_idx(username);
    if (idx < 0) return false;
    user_account_t *u = &g_users[idx];
    if (actor_uid != 0 && actor_uid != u->uid) {
        audit_log(AUDIT_CAP_DENY, actor_uid, "Unauthorized passwd attempt for '%s'", u->username);
        return false;
    }
    csprng_bytes(u->salt, sizeof(u->salt));
    pbkdf2_sha256(new_pw, strlen(new_pw), u->salt, sizeof(u->salt),
                  u->pbkdf2_iters, u->pw_hash, sizeof(u->pw_hash));
    audit_log(AUDIT_CRYPTO, actor_uid, "Password rotated for '%s' (PBKDF2-SHA256)", u->username);
    return true;
}

bool auth_switch_user(const char *username) {
    int idx = find_idx(username);
    if (idx < 0) return false;
    g_current_idx = idx;
    return true;
}

const user_account_t *auth_current_user(void) {
    if (g_current_idx < 0 || g_current_idx >= MAX_USERS) return NULL;
    return &g_users[g_current_idx];
}

uid_t auth_current_uid(void) {
    return (g_current_idx >= 0) ? g_users[g_current_idx].uid : 65534;
}

gid_t auth_current_gid(void) {
    return (g_current_idx >= 0) ? g_users[g_current_idx].gid : 65534;
}

uint64_t auth_current_caps(void) {
    return (g_current_idx >= 0) ? g_users[g_current_idx].caps : 0;
}

void auth_drop_caps(uint64_t mask) {
    if (g_current_idx >= 0) {
        g_users[g_current_idx].caps &= ~mask;
        audit_log(AUDIT_INFO, g_users[g_current_idx].uid, "Dropped capabilities mask 0x%llx", (unsigned long long)mask);
    }
}
