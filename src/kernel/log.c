#include <bastion/kernel.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

#define KLOG_MAX 192

typedef struct {
    uint64_t    uptime_ms;
    log_level_t level;
    char        subsys[12];
    char        msg[112];
} klog_entry_t;

static klog_entry_t g_log[KLOG_MAX];
static uint32_t g_head = 0;
static uint32_t g_count = 0;
static bool g_echo = true;

static const char *lvl_tag(log_level_t l) {
    switch (l) {
        case LOG_DEBUG: return "\x1b[90mDBG\x1b[0m";
        case LOG_INFO:  return "\x1b[36mINF\x1b[0m";
        case LOG_OK:    return "\x1b[32m OK\x1b[0m";
        case LOG_WARN:  return "\x1b[33mWRN\x1b[0m";
        case LOG_ERROR: return "\x1b[31mERR\x1b[0m";
        case LOG_SEC:   return "\x1b[35mSEC\x1b[0m";
        default:        return "LOG";
    }
}

void klog_set_console_echo(bool enabled) { g_echo = enabled; }

void klog(log_level_t level, const char *subsys, const char *fmt, ...) {
    char msg[112];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    klog_entry_t *e = &g_log[g_head];
    e->uptime_ms = pit_uptime_ms();
    e->level = level;
    strlcpy(e->subsys, subsys ? subsys : "kern", sizeof(e->subsys));
    strlcpy(e->msg, msg, sizeof(e->msg));

    g_head = (g_head + 1) % KLOG_MAX;
    if (g_count < KLOG_MAX) g_count++;

    if (g_echo) {
        kprintf("[%6llu.%03llu] [%s] %-6s: %s\n",
                (unsigned long long)(e->uptime_ms / 1000),
                (unsigned long long)(e->uptime_ms % 1000),
                lvl_tag(level), e->subsys, e->msg);
    }
}

void klog_dump(void) {
    uint32_t start = (g_count < KLOG_MAX) ? 0 : g_head;
    for (uint32_t i = 0; i < g_count; i++) {
        uint32_t idx = (start + i) % KLOG_MAX;
        const klog_entry_t *e = &g_log[idx];
        kprintf("[%6llu.%03llu] [%s] %-6s: %s\n",
                (unsigned long long)(e->uptime_ms / 1000),
                (unsigned long long)(e->uptime_ms % 1000),
                lvl_tag(e->level), e->subsys, e->msg);
    }
}
