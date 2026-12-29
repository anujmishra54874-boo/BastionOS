#ifndef BASTION_SEC_H
#define BASTION_SEC_H

#include <bastion/types.h>
#include <bastion/net.h>

/* Linux-inspired Capability bitmask */
#define CAP_NET_RAW     (1ULL << 0)  /* Packet sniffer, raw frames */
#define CAP_NET_ADMIN   (1ULL << 1)  /* Interface config, firewall */
#define CAP_SYS_ADMIN   (1ULL << 2)  /* Reboot, poweroff, system control */
#define CAP_FS_ADMIN    (1ULL << 3)  /* Bypass file perms, chmod/chown */
#define CAP_AUDIT_READ  (1ULL << 4)  /* Read hash-chained audit log */
#define CAP_AUDIT_ADMIN (1ULL << 5)  /* Audit policy & self-tests */
#define CAP_IDS_ADMIN   (1ULL << 6)  /* Configure/clear IDS alerts */
#define CAP_EXEC_USER   (1ULL << 7)  /* Launch Ring 3 ELF binaries */
#define CAP_CRYPTO_KEY  (1ULL << 8)  /* Access vault/CSPRNG status */
#define CAP_NET_SCAN    (1ULL << 9)  /* Port scanning & ARP sweeps */
#define CAP_ALL         0x03FFULL

const char *cap_name(uint64_t bit);
void cap_format(uint64_t mask, char *buf, size_t size);
bool cap_check(uint64_t held, uint64_t needed, const char *action);

/* Users & RBAC */
#define MAX_USERS 16

typedef struct {
    bool     used;
    uid_t    uid;
    gid_t    gid;
    char     username[32];
    char     home[64];
    char     role[24];
    uint8_t  salt[16];
    uint8_t  pw_hash[32];   /* PBKDF2-HMAC-SHA256 */
    uint32_t pbkdf2_iters;
    uint64_t caps;
    uint32_t fail_count;
    uint64_t lock_until_ms;
} user_account_t;

void auth_init(void);
const user_account_t *auth_find(const char *username);
const user_account_t *auth_find_uid(uid_t uid);
bool auth_verify_password(const char *username, const char *password, char *err_buf, size_t err_cap);
bool auth_change_password(uid_t actor_uid, const char *username, const char *new_pw);
const user_account_t *auth_current_user(void);
bool auth_switch_user(const char *username);
uid_t auth_current_uid(void);
gid_t auth_current_gid(void);
uint64_t auth_current_caps(void);
void auth_drop_caps(uint64_t mask);

/* Hash-chained tamper-evident Audit Log */
#define AUDIT_MAX_ENTRIES 128

typedef enum {
    AUDIT_INFO = 0,
    AUDIT_AUTH_OK,
    AUDIT_AUTH_FAIL,
    AUDIT_CAP_DENY,
    AUDIT_SYSCALL_DENY,
    AUDIT_FW_DROP,
    AUDIT_IDS_ALERT,
    AUDIT_FS_SEC,
    AUDIT_USER_FAULT,
    AUDIT_CRYPTO,
    AUDIT_FIM_ALERT
} audit_type_t;

typedef struct {
    uint64_t seq;
    uint64_t uptime_ms;
    uint64_t epoch;
    uid_t    uid;
    audit_type_t type;
    char     message[112];
    uint8_t  prev_hash[32];
    uint8_t  entry_hash[32];
} audit_entry_t;

void audit_init(void);
void audit_log(audit_type_t type, uid_t uid, const char *fmt, ...);
bool audit_verify_chain(uint64_t *checked_out, uint64_t *bad_seq_out);
uint64_t audit_count(void);
const audit_entry_t *audit_get_entry(uint64_t idx);
const char *audit_type_name(audit_type_t t);
void audit_debug_tamper_test(uint64_t idx); /* Controlled tamper test for self-verification */

/* Firewall (L3/L4 packet filter) */
#define FW_MAX_RULES 32
typedef enum { FW_ALLOW = 0, FW_DROP = 1, FW_LOG_DROP = 2 } fw_action_t;
typedef enum { FW_DIR_ANY = 0, FW_DIR_IN = 1, FW_DIR_OUT = 2 } fw_dir_t;

typedef struct {
    bool        used;
    bool        enabled;
    fw_action_t action;
    fw_dir_t    dir;
    uint8_t     proto;      /* 0 = ANY, 1=ICMP, 6=TCP, 17=UDP */
    uint32_t    src_ip;     /* 0 = ANY */
    uint32_t    src_mask;
    uint32_t    dst_ip;     /* 0 = ANY */
    uint32_t    dst_mask;
    uint16_t    dst_port_min;
    uint16_t    dst_port_max;
    uint64_t    hits;
    char        comment[32];
} fw_rule_t;

void fw_init(void);
bool fw_inspect(const pkt_meta_t *meta); /* returns true=ALLOW, false=DROP */
int  fw_add_rule(fw_action_t action, fw_dir_t dir, uint8_t proto,
                 uint32_t src_ip, uint32_t src_mask,
                 uint32_t dst_ip, uint32_t dst_mask,
                 uint16_t port_min, uint16_t port_max, const char *comment);
bool fw_del_rule(int id);
void fw_set_default_drop(bool drop);
bool fw_get_default_drop(void);
void fw_set_enabled(bool enabled);
bool fw_is_enabled(void);
void fw_flush(void);
const fw_rule_t *fw_get_rule(int id);
void fw_get_stats(uint64_t *allowed, uint64_t *dropped);

/* BastionIDS — Real-time Network Intrusion Detection System */
#define IDS_MAX_ALERTS 64
typedef enum { IDS_LOW = 0, IDS_MED = 1, IDS_HIGH = 2, IDS_CRIT = 3 } ids_sev_t;

typedef struct {
    uint64_t  id;
    uint64_t  uptime_ms;
    ids_sev_t severity;
    uint32_t  src_ip;
    uint32_t  dst_ip;
    uint16_t  dst_port;
    char      sig_name[36];
    char      detail[72];
} ids_alert_t;

void ids_init(void);
void ids_set_enabled(bool enabled);
bool ids_is_enabled(void);
void ids_inspect(const pkt_meta_t *meta);
void ids_raise_arp_spoof(uint32_t ip, const uint8_t old_mac[6], const uint8_t new_mac[6]);
int  ids_alert_count(void);
const ids_alert_t *ids_get_alert(int idx);
void ids_clear_alerts(void);
uint64_t ids_packets_inspected(void);
const char *ids_sev_name(ids_sev_t s);

/* Packet Sniffer & PCAP export */
#define SNIFF_MAX_PKTS 64
typedef struct {
    uint64_t uptime_ms;
    uint16_t orig_len;
    uint16_t cap_len;
    bool     outbound;
    uint8_t  data[256];
} sniff_pkt_t;

void sniff_init(void);
void sniff_capture_hook(const pkt_meta_t *meta);
void sniff_set_active(bool active, uint8_t proto_filter, uint16_t port_filter);
bool sniff_is_active(void);
void sniff_clear(void);
int  sniff_count(void);
const sniff_pkt_t *sniff_get(int idx);
int  sniff_export_pcap(const char *vfs_path);

/* Recon Scanner */
typedef struct {
    uint16_t port;
    bool     open;
    char     service[16];
    char     banner[64];
} scan_port_result_t;

const char *scan_service_name(uint16_t port);
int  scan_tcp_range(uint32_t target_ip, uint16_t start_port, uint16_t end_port,
                    bool grab_banner, scan_port_result_t *results, int max_results);
int  scan_arp_sweep(uint32_t base_ip, uint8_t host_start, uint8_t host_end,
                    uint32_t *found_ips, uint8_t found_macs[][6], int max_found);

/* Security Audit, Hardening & FIM */
void sec_fim_init(void);
int  sec_fim_baseline(void);
int  sec_fim_verify(bool verbose);
int  sec_hardening_report(bool verbose);

/* Encrypted Vault (ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256) */
int vault_seal(const char *vfs_path, const char *passphrase, const uint8_t *pt, size_t len);
int vault_open(const char *vfs_path, const char *passphrase, uint8_t *pt_out, size_t cap, size_t *out_len);

/* Password strength & dictionary hash auditor */
typedef struct {
    int entropy_bits;
    int score; /* 0-100 */
    const char *rating;
    const char *crack_time;
    bool has_lower, has_upper, has_digit, has_sym;
    bool is_common;
} pw_strength_t;

void pw_evaluate(const char *pw, pw_strength_t *out);
bool hash_dict_audit(const char *target_hex_sha256, char *found_pw, size_t cap, uint32_t *tested_out);

#endif /* BASTION_SEC_H */
