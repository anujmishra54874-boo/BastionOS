#include <bastion/sec.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static fw_rule_t g_rules[FW_MAX_RULES];
static bool g_enabled = true;
static bool g_default_drop = false;
static uint64_t g_allowed = 0;
static uint64_t g_dropped = 0;

void fw_init(void) {
    memset(g_rules, 0, sizeof(g_rules));
    g_enabled = true;
    g_default_drop = false;
    g_allowed = 0;
    g_dropped = 0;

    /* Hardened baseline inbound rules */
    fw_add_rule(FW_LOG_DROP, FW_DIR_IN, IP_PROTO_TCP, 0, 0, 0, 0, 23, 23, "block-inbound-telnet");
    fw_add_rule(FW_LOG_DROP, FW_DIR_IN, IP_PROTO_TCP, 0, 0, 0, 0, 445, 445, "block-inbound-smb");
    fw_add_rule(FW_LOG_DROP, FW_DIR_IN, IP_PROTO_TCP, 0, 0, 0, 0, 135, 139, "block-inbound-netbios");
    fw_add_rule(FW_LOG_DROP, FW_DIR_IN, IP_PROTO_TCP, 0, 0, 0, 0, 3389, 3389, "block-inbound-rdp");
}

int fw_add_rule(fw_action_t action, fw_dir_t dir, uint8_t proto,
                uint32_t src_ip, uint32_t src_mask,
                uint32_t dst_ip, uint32_t dst_mask,
                uint16_t port_min, uint16_t port_max, const char *comment) {
    for (int i = 0; i < FW_MAX_RULES; i++) {
        if (!g_rules[i].used) {
            fw_rule_t *r = &g_rules[i];
            memset(r, 0, sizeof(*r));
            r->used = true;
            r->enabled = true;
            r->action = action;
            r->dir = dir;
            r->proto = proto;
            r->src_ip = src_ip;
            r->src_mask = src_mask;
            r->dst_ip = dst_ip;
            r->dst_mask = dst_mask;
            r->dst_port_min = port_min;
            r->dst_port_max = (port_max >= port_min) ? port_max : port_min;
            strlcpy(r->comment, comment ? comment : "user-rule", sizeof(r->comment));
            return i;
        }
    }
    return -ENOSPC;
}

bool fw_del_rule(int id) {
    if (id < 0 || id >= FW_MAX_RULES || !g_rules[id].used) return false;
    g_rules[id].used = false;
    return true;
}

void fw_set_default_drop(bool drop) { g_default_drop = drop; }
bool fw_get_default_drop(void) { return g_default_drop; }
void fw_set_enabled(bool enabled) { g_enabled = enabled; }
bool fw_is_enabled(void) { return g_enabled; }
void fw_flush(void) { memset(g_rules, 0, sizeof(g_rules)); }

const fw_rule_t *fw_get_rule(int id) {
    if (id < 0 || id >= FW_MAX_RULES || !g_rules[id].used) return NULL;
    return &g_rules[id];
}

void fw_get_stats(uint64_t *allowed, uint64_t *dropped) {
    if (allowed) *allowed = g_allowed;
    if (dropped) *dropped = g_dropped;
}

bool fw_inspect(const pkt_meta_t *m) {
    if (!g_enabled) {
        g_allowed++;
        return true;
    }

    for (int i = 0; i < FW_MAX_RULES; i++) {
        fw_rule_t *r = &g_rules[i];
        if (!r->used || !r->enabled) continue;
        if (r->dir == FW_DIR_IN && m->outbound) continue;
        if (r->dir == FW_DIR_OUT && !m->outbound) continue;
        if (r->proto != 0 && r->proto != m->ip_proto) continue;
        if (r->src_mask && ((m->src_ip & r->src_mask) != (r->src_ip & r->src_mask))) continue;
        if (r->dst_mask && ((m->dst_ip & r->dst_mask) != (r->dst_ip & r->dst_mask))) continue;
        if (r->dst_port_min != 0 || r->dst_port_max != 0) {
            if (m->dst_port < r->dst_port_min || m->dst_port > r->dst_port_max) continue;
        }

        r->hits++;
        if (r->action == FW_ALLOW) {
            g_allowed++;
            return true;
        }
        g_dropped++;
        if (r->action == FW_LOG_DROP) {
            char sip[20], dip[20];
            ip_format(m->src_ip, sip, sizeof(sip));
            ip_format(m->dst_ip, dip, sizeof(dip));
            audit_log(AUDIT_FW_DROP, 0, "FW DROP [%s] %s %s -> %s:%u",
                      r->comment, m->outbound ? "OUT" : "IN", sip, dip, m->dst_port);
        }
        return false;
    }

    if (g_default_drop) {
        g_dropped++;
        return false;
    }
    g_allowed++;
    return true;
}
