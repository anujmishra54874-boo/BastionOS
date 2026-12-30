#include <bastion/kernel.h>
#include <bastion/drivers.h>
#include <bastion/mm.h>
#include <bastion/fs.h>
#include <bastion/net.h>
#include <bastion/sec.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

#define SHELL_MAX_LINE 256
#define SHELL_MAX_ARGS 24
#define SHELL_HIST_MAX 16

static char g_cwd[VFS_PATH_MAX] = "/";
static char g_hist[SHELL_HIST_MAX][SHELL_MAX_LINE];
static int  g_hist_count = 0;

static const char *g_cmd_names[] = {
    "help","clear","uname","date","uptime","free","ps","kill","dmesg","lspci",
    "cpuinfo","theme","history","reboot","poweroff","whoami","id","caps","dropcap",
    "su","passwd","logout","ls","cd","pwd","cat","echo","touch","mkdir","rm","cp",
    "mv","head","tail","grep","wc","stat","chmod","chown","hexdump","strings","find",
    "ifconfig","arp","ping","dns","nc","httpget","netstat","ai","sniff","pcap","fw",
    "ids","scan","arpscan","sha256","sha512","hmac","pbkdf2","aes256","chacha20","vault",
    "rand","base64","crc32","pwstrength","hashaudit","fim","audit","hardening",
    "selftest","usertest","exec","secinfo", NULL
};

static int read_line(char *buf, size_t cap, bool secret, bool use_history) {
    size_t len = 0;
    int hist_pos = g_hist_count;
    buf[0] = '\0';

    for (;;) {
        int k = console_getc();
        if (k == '\n' || k == '\r') {
            console_putc('\n');
            buf[len] = '\0';
            if (!secret && use_history && len > 0) {
                int slot = g_hist_count % SHELL_HIST_MAX;
                strlcpy(g_hist[slot], buf, SHELL_MAX_LINE);
                g_hist_count++;
            }
            return (int)len;
        } else if (k == 3) { /* Ctrl-C */
            console_puts("^C\n");
            buf[0] = '\0';
            return 0;
        } else if (k == 12) { /* Ctrl-L */
            console_clear();
            return -2;
        } else if (k == '\b') {
            if (len > 0) {
                len--;
                buf[len] = '\0';
                if (!secret) console_puts("\b \b");
            }
        } else if (k == '\t' && !secret && len > 0) {
            for (int i = 0; g_cmd_names[i]; i++) {
                if (strncmp(g_cmd_names[i], buf, len) == 0) {
                    const char *rest = g_cmd_names[i] + len;
                    while (*rest && len + 1 < cap) {
                        buf[len++] = *rest;
                        console_putc(*rest++);
                    }
                    buf[len] = '\0';
                    break;
                }
            }
        } else if (k == KEY_UP && use_history && g_hist_count > 0) {
            if (hist_pos > 0 && hist_pos > g_hist_count - SHELL_HIST_MAX) {
                hist_pos--;
                while (len > 0) { console_puts("\b \b"); len--; }
                strlcpy(buf, g_hist[hist_pos % SHELL_HIST_MAX], cap);
                len = strlen(buf);
                console_puts(buf);
            }
        } else if (k == KEY_DOWN && use_history && g_hist_count > 0) {
            while (len > 0) { console_puts("\b \b"); len--; }
            if (hist_pos + 1 < g_hist_count) {
                hist_pos++;
                strlcpy(buf, g_hist[hist_pos % SHELL_HIST_MAX], cap);
                len = strlen(buf);
                console_puts(buf);
            } else {
                hist_pos = g_hist_count;
                buf[0] = '\0';
            }
        } else if (k >= 0x20 && k <= 0x7E && len + 1 < cap) {
            buf[len++] = (char)k;
            buf[len] = '\0';
            console_putc(secret ? '*' : (char)k);
        }
    }
}

static void resolve_abs(const char *arg, char *out, size_t cap) {
    vfs_normalize_path(g_cwd, arg, out, cap);
}

static bool require_cap(uint64_t cap, const char *action) {
    if (cap_check(auth_current_caps(), cap, action)) return true;
    kprintf("\x1b[91mPermission denied: missing %s\x1b[0m\n", cap_name(cap));
    return false;
}

static void fmt_mode(uint8_t type, uint32_t m, char out[11]) {
    out[0] = (type == VFS_DIR) ? 'd' : (type == VFS_PROC) ? 'p' : '-';
    out[1] = (m & 0400) ? 'r' : '-'; out[2] = (m & 0200) ? 'w' : '-'; out[3] = (m & 0100) ? 'x' : '-';
    out[4] = (m & 0040) ? 'r' : '-'; out[5] = (m & 0020) ? 'w' : '-'; out[6] = (m & 0010) ? 'x' : '-';
    out[7] = (m & 0004) ? 'r' : '-'; out[8] = (m & 0002) ? 'w' : '-'; out[9] = (m & 0001) ? 'x' : '-';
    out[10] = '\0';
}

static int parse_args(char *line, char *argv[SHELL_MAX_ARGS]) {
    int argc = 0;
    char *p = line;
    while (*p && argc < SHELL_MAX_ARGS) {
        while (*p && isspace((uint8_t)*p)) p++;
        if (!*p) break;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            argv[argc++] = p;
            while (*p && *p != q) p++;
            if (*p) *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && !isspace((uint8_t)*p)) p++;
            if (*p) *p++ = '\0';
        }
    }
    return argc;
}

static void print_hexdump(const uint8_t *data, size_t len) {
    for (size_t off = 0; off < len; off += 16) {
        kprintf("%04zx: ", off);
        for (size_t i = 0; i < 16; i++) {
            if (off + i < len) kprintf("%02x ", data[off + i]);
            else kprintf("   ");
        }
        kprintf(" |");
        for (size_t i = 0; i < 16 && off + i < len; i++) {
            uint8_t c = data[off + i];
            kprintf("%c", isprint(c) ? (char)c : '.');
        }
        kprintf("|\n");
    }
}

static void cmd_help(void) {
    kprintf("\x1b[36m=== BastionOS v%s (%s) Command Suite ===\x1b[0m\n", BASTION_VERSION_STR, BASTION_CODENAME);
    kprintf("\x1b[93mSystem:\x1b[0m    uname date uptime free ps kill dmesg lspci cpuinfo theme history clear reboot poweroff\n");
    kprintf("\x1b[93mIdentity:\x1b[0m  whoami id caps dropcap su passwd logout\n");
    kprintf("\x1b[93mFiles:\x1b[0m     ls cd pwd cat echo touch mkdir rm cp mv head tail grep wc stat chmod chown hexdump strings find\n");
    kprintf("\x1b[93mNetwork:\x1b[0m   ifconfig arp ping dns nc httpget netstat ai\n");
    kprintf("\x1b[93mSecurity:\x1b[0m  fw ids sniff pcap scan arpscan fim audit hardening selftest usertest exec secinfo\n");
    kprintf("\x1b[93mCrypto:\x1b[0m    sha256 sha512 hmac pbkdf2 aes256 chacha20 vault rand base64 crc32 pwstrength hashaudit\n");
    kprintf("\x1b[90mTips: Tab completes commands | Up/Down history | '>' / '>>' redirect | ';' chains commands\x1b[0m\n");
}

static void run_user_elf(const char *path) {
    if (!require_cap(CAP_EXEC_USER, "exec")) return;
    uint8_t *buf = (uint8_t *)kmalloc(65536);
    if (!buf) { kprintf("OOM\n"); return; }
    ssize_t n = vfs_read_file(path, buf, 65536);
    if (n <= 0) {
        kprintf("exec: cannot read '%s'\n", path);
        kfree(buf);
        return;
    }
    pid_t pid = sched_spawn_user(path, buf, (size_t)n,
                                 auth_current_uid(), auth_current_gid(), auth_current_caps());
    kfree(buf);
    if (pid < 0) {
        kprintf("exec: failed (%d)\n", pid);
        return;
    }
    int code = 0; bool faulted = false;
    sched_wait_pid(pid, &code, &faulted, 5000);
    if (faulted) {
        kprintf("\x1b[93m[SANDBOX] Process pid=%d trapped & killed (exit=%d); kernel intact!\x1b[0m\n", pid, code);
    } else {
        kprintf("[EXIT] pid=%d code=%d\n", pid, code);
    }
}

static void cmd_fw(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "status") == 0) {
        uint64_t a = 0, d = 0;
        fw_get_stats(&a, &d);
        kprintf("Firewall: %s | Default: %s | Allowed: %llu | Dropped: %llu\n",
                fw_is_enabled() ? "\x1b[92mON\x1b[0m" : "\x1b[91mOFF\x1b[0m",
                fw_get_default_drop() ? "DROP" : "ALLOW",
                (unsigned long long)a, (unsigned long long)d);
        kprintf("\x1b[36mID  ACT       DIR  PROTO PORT       HITS   COMMENT\x1b[0m\n");
        for (int i = 0; i < FW_MAX_RULES; i++) {
            const fw_rule_t *r = fw_get_rule(i);
            if (!r) continue;
            const char *act = (r->action == FW_ALLOW) ? "ALLOW" : (r->action == FW_LOG_DROP ? "LOG_DROP" : "DROP");
            const char *dir = (r->dir == FW_DIR_IN) ? "IN" : (r->dir == FW_DIR_OUT ? "OUT" : "ANY");
            const char *pr  = (r->proto == IP_PROTO_TCP) ? "TCP" : (r->proto == IP_PROTO_UDP ? "UDP" : (r->proto == IP_PROTO_ICMP ? "ICMP" : "ANY"));
            char pbuf[16];
            snprintf(pbuf, sizeof(pbuf), "%u-%u", r->dst_port_min, r->dst_port_max);
            kprintf("%-3d %-9s %-4s %-5s %-11s %-6llu %s\n",
                    i, act, dir, pr, pbuf,
                    (unsigned long long)r->hits, r->comment);
        }
        return;
    }
    if (!require_cap(CAP_NET_ADMIN, "fw")) return;
    if (strcmp(argv[1], "on") == 0) { fw_set_enabled(true); kprintf("Firewall enabled\n"); }
    else if (strcmp(argv[1], "off") == 0) { fw_set_enabled(false); kprintf("Firewall disabled\n"); }
    else if (strcmp(argv[1], "default") == 0 && argc >= 3) {
        fw_set_default_drop(strcasecmp(argv[2], "drop") == 0);
        kprintf("Default policy set to %s\n", fw_get_default_drop() ? "DROP" : "ALLOW");
    } else if (strcmp(argv[1], "del") == 0 && argc >= 3) {
        kprintf("%s\n", fw_del_rule(atoi(argv[2])) ? "Rule deleted" : "Rule not found");
    } else if (strcmp(argv[1], "flush") == 0) {
        fw_flush(); kprintf("All firewall rules flushed\n");
    } else if ((strcmp(argv[1], "block") == 0 || strcmp(argv[1], "allow") == 0) && argc >= 4) {
        fw_action_t act = (strcmp(argv[1], "allow") == 0) ? FW_ALLOW : FW_LOG_DROP;
        uint8_t proto = 0;
        if (strcasecmp(argv[2], "tcp") == 0) proto = IP_PROTO_TCP;
        else if (strcasecmp(argv[2], "udp") == 0) proto = IP_PROTO_UDP;
        else if (strcasecmp(argv[2], "icmp") == 0) proto = IP_PROTO_ICMP;
        uint16_t port = (uint16_t)atoi(argv[3]);
        fw_dir_t dir = FW_DIR_ANY;
        if (argc >= 5 && strcasecmp(argv[4], "in") == 0) dir = FW_DIR_IN;
        else if (argc >= 5 && strcasecmp(argv[4], "out") == 0) dir = FW_DIR_OUT;
        int id = fw_add_rule(act, dir, proto, 0, 0, 0, 0, port, port, argv[1]);
        kprintf("Added rule #%d (%s %s port %u)\n", id, argv[1], argv[2], port);
    } else {
        kprintf("Usage: fw [status|on|off|default allow|drop|block <tcp|udp|icmp|any> <port> [in|out]|allow ...|del <id>|flush]\n");
    }
}

static void cmd_ids(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "on") == 0) {
        if (!require_cap(CAP_IDS_ADMIN, "ids")) return;
        ids_set_enabled(true); kprintf("BastionIDS enabled\n"); return;
    }
    if (argc >= 2 && strcmp(argv[1], "off") == 0) {
        if (!require_cap(CAP_IDS_ADMIN, "ids")) return;
        ids_set_enabled(false); kprintf("BastionIDS disabled\n"); return;
    }
    if (argc >= 2 && strcmp(argv[1], "clear") == 0) {
        if (!require_cap(CAP_IDS_ADMIN, "ids")) return;
        ids_clear_alerts(); kprintf("IDS alerts cleared\n"); return;
    }
    kprintf("BastionIDS: %s | Packets Inspected: %llu | Alerts: %d\n",
            ids_is_enabled() ? "\x1b[92mACTIVE\x1b[0m" : "\x1b[91mOFF\x1b[0m",
            (unsigned long long)ids_packets_inspected(), ids_alert_count());
    int n = ids_alert_count();
    for (int i = 0; i < n; i++) {
        const ids_alert_t *a = ids_get_alert(i);
        if (!a) continue;
        char sip[20];
        ip_format(a->src_ip, sip, sizeof(sip));
        kprintf("  #%llu [%s] %-22s src=%s dport=%u | %s\n",
                (unsigned long long)a->id, ids_sev_name(a->severity),
                a->sig_name, sip, a->dst_port, a->detail);
    }
}

static void cmd_sniff(int argc, char **argv) {
    if (!require_cap(CAP_NET_RAW, "sniff")) return;
    if (argc >= 2 && strcmp(argv[1], "start") == 0) {
        uint8_t proto = 0; uint16_t port = 0;
        if (argc >= 3) {
            if (strcasecmp(argv[2], "tcp") == 0) proto = IP_PROTO_TCP;
            else if (strcasecmp(argv[2], "udp") == 0) proto = IP_PROTO_UDP;
            else if (strcasecmp(argv[2], "icmp") == 0) proto = IP_PROTO_ICMP;
        }
        if (argc >= 4) port = (uint16_t)atoi(argv[3]);
        sniff_clear();
        sniff_set_active(true, proto, port);
        kprintf("Packet capture STARTED (promiscuous=%s)\n", e1000_get_promisc() ? "ON" : "OFF");
    } else if (argc >= 2 && strcmp(argv[1], "stop") == 0) {
        sniff_set_active(false, 0, 0);
        kprintf("Packet capture STOPPED (%d packets captured)\n", sniff_count());
    } else if (argc >= 2 && strcmp(argv[1], "dump") == 0) {
        int n = sniff_count();
        kprintf("Captured packets: %d\n", n);
        for (int i = 0; i < n && i < 24; i++) {
            const sniff_pkt_t *p = sniff_get(i);
            if (!p) continue;
            kprintf("  [%02d] %s %uB (t=%llums)\n", i, p->outbound ? "TX" : "RX",
                    p->orig_len, (unsigned long long)p->uptime_ms);
            if (argc >= 3 && strcmp(argv[2], "hex") == 0) {
                print_hexdump(p->data, MIN((size_t)p->cap_len, (size_t)64));
            }
        }
    } else {
        kprintf("Sniffer: %s | Buffered: %d pkts | Usage: sniff [start [tcp|udp|icmp] [port]|stop|dump [hex]]\n",
                sniff_is_active() ? "CAPTURING" : "IDLE", sniff_count());
    }
}

static void dispatch_single(char *line) {
    /* Strip leading/trailing whitespace */
    while (*line && isspace((uint8_t)*line)) line++;
    size_t sl = strlen(line);
    while (sl > 0 && isspace((uint8_t)line[sl - 1])) line[--sl] = '\0';
    if (!*line || line[0] == '#') return;

    /* Check for output redirection (> or >>) */
    char redir_path[VFS_PATH_MAX];
    redir_path[0] = '\0';
    bool append = false;
    char *gt = strchr(line, '>');
    if (gt) {
        *gt++ = '\0';
        if (*gt == '>') { append = true; gt++; }
        while (*gt && isspace((uint8_t)*gt)) gt++;
        resolve_abs(gt, redir_path, sizeof(redir_path));
    }

    char *argv[SHELL_MAX_ARGS];
    int argc = parse_args(line, argv);
    if (argc == 0) return;

    char *cap_buf = NULL;
    size_t cap_len = 0;
    if (redir_path[0]) {
        cap_buf = (char *)kmalloc(16384);
        if (cap_buf) console_set_output_capture(cap_buf, 16384, &cap_len);
    }

    const char *cmd = argv[0];

    if (strcmp(cmd, "help") == 0) {
        cmd_help();
    } else if (strcmp(cmd, "clear") == 0) {
        console_clear();
    } else if (strcmp(cmd, "uname") == 0) {
        kprintf("BastionOS %s (%s) x86_64 BastionKernel (zero Linux code)\n", BASTION_VERSION_STR, BASTION_CODENAME);
    } else if (strcmp(cmd, "date") == 0) {
        rtc_time_t t; char buf[32];
        rtc_read_utc(&t); rtc_format_iso(&t, buf, sizeof(buf));
        kprintf("%s\n", buf);
    } else if (strcmp(cmd, "uptime") == 0) {
        uint64_t ms = pit_uptime_ms();
        kprintf("up %llu.%03llu s\n", (unsigned long long)(ms / 1000), (unsigned long long)(ms % 1000));
    } else if (strcmp(cmd, "free") == 0) {
        pmm_stats_t ps; heap_stats_t hs;
        pmm_get_stats(&ps); heap_get_stats(&hs);
        kprintf("RAM:  %llu KiB total | %llu KiB used | %llu KiB free | %llu frames zeroed-on-free\n",
                (unsigned long long)(ps.total_bytes / 1024),
                (unsigned long long)((ps.used_frames * PAGE_SIZE) / 1024),
                (unsigned long long)(ps.free_bytes / 1024),
                (unsigned long long)ps.zeroed_on_free);
        kprintf("Heap: %llu KiB total | %llu B used | %llu B free | corrupt=%llu dblfree_blk=%llu\n",
                (unsigned long long)(hs.heap_size / 1024),
                (unsigned long long)hs.used_bytes, (unsigned long long)hs.free_bytes,
                (unsigned long long)hs.corruption_detected, (unsigned long long)hs.double_free_blocked);
    } else if (strcmp(cmd, "ps") == 0) {
        sched_dump_ps();
    } else if (strcmp(cmd, "kill") == 0 && argc >= 2) {
        if (!require_cap(CAP_SYS_ADMIN, "kill")) goto done;
        int rc = sched_kill_pid(atoi(argv[1]));
        kprintf("kill: %s\n", rc == 0 ? "terminated" : "failed");
    } else if (strcmp(cmd, "dmesg") == 0) {
        klog_dump();
    } else if (strcmp(cmd, "lspci") == 0) {
        for (int i = 0; i < pci_device_count(); i++) {
            const pci_device_t *d = pci_get_device(i);
            kprintf("%02x:%02x.%u  %04x:%04x  %s\n",
                    d->bus, d->slot, d->func, d->vendor_id, d->device_id,
                    pci_class_name(d->class_code, d->subclass));
        }
    } else if (strcmp(cmd, "cpuinfo") == 0) {
        char tmp[512];
        ssize_t n = vfs_read_file("/proc/cpuinfo", tmp, sizeof(tmp) - 1);
        if (n > 0) { tmp[n] = '\0'; console_puts(tmp); }
    } else if (strcmp(cmd, "theme") == 0) {
        if (argc < 2) kprintf("Usage: theme <cyber|matrix|amber|ocean>\n");
        else if (strcmp(argv[1], "matrix") == 0) console_set_theme(THEME_MATRIX);
        else if (strcmp(argv[1], "amber") == 0) console_set_theme(THEME_AMBER);
        else if (strcmp(argv[1], "ocean") == 0) console_set_theme(THEME_OCEAN);
        else console_set_theme(THEME_CYBER_DARK);
        console_clear();
    } else if (strcmp(cmd, "history") == 0) {
        int start = (g_hist_count > SHELL_HIST_MAX) ? (g_hist_count - SHELL_HIST_MAX) : 0;
        for (int i = start; i < g_hist_count; i++) {
            kprintf(" %3d  %s\n", i + 1, g_hist[i % SHELL_HIST_MAX]);
        }
    } else if (strcmp(cmd, "reboot") == 0) {
        if (require_cap(CAP_SYS_ADMIN, "reboot")) cpu_reboot();
    } else if (strcmp(cmd, "poweroff") == 0) {
        if (require_cap(CAP_SYS_ADMIN, "poweroff") || strcmp(auth_current_user()->username, "secops") == 0) {
            kprintf("BastionOS shutting down safely...\n");
            pit_sleep_ms(100);
            acpi_poweroff();
        }
    } else if (strcmp(cmd, "whoami") == 0) {
        kprintf("%s\n", auth_current_user() ? auth_current_user()->username : "none");
    } else if (strcmp(cmd, "id") == 0) {
        const user_account_t *u = auth_current_user();
        char cbuf[256]; cap_format(u->caps, cbuf, sizeof(cbuf));
        kprintf("uid=%u(%s) gid=%u role=%s caps=[%s]\n", u->uid, u->username, u->gid, u->role, cbuf);
    } else if (strcmp(cmd, "caps") == 0) {
        char cbuf[256]; cap_format(auth_current_caps(), cbuf, sizeof(cbuf));
        kprintf("0x%llx: %s\n", (unsigned long long)auth_current_caps(), cbuf);
    } else if (strcmp(cmd, "dropcap") == 0 && argc >= 2) {
        uint64_t mask = strtoul_base(argv[1], NULL, 0);
        auth_drop_caps(mask);
        kprintf("Dropped mask 0x%llx; remaining=0x%llx\n",
                (unsigned long long)mask, (unsigned long long)auth_current_caps());
    } else if (strcmp(cmd, "su") == 0) {
        const char *target = (argc >= 2) ? argv[1] : "root";
        char pw[64], err[64];
        kprintf("Password for %s: ", target);
        read_line(pw, sizeof(pw), true, false);
        if (auth_verify_password(target, pw, err, sizeof(err))) {
            auth_switch_user(target);
            strlcpy(g_cwd, auth_current_user()->home, sizeof(g_cwd));
            console_update_status();
            kprintf("Switched to %s\n", target);
        } else {
            kprintf("\x1b[91m%s\x1b[0m\n", err);
        }
        secure_zero(pw, sizeof(pw));
    } else if (strcmp(cmd, "passwd") == 0) {
        const char *target = (argc >= 2) ? argv[1] : auth_current_user()->username;
        char pw[64];
        kprintf("New password for %s (min 6 chars): ", target);
        read_line(pw, sizeof(pw), true, false);
        kprintf("%s\n", auth_change_password(auth_current_uid(), target, pw) ? "Password updated." : "Failed.");
        secure_zero(pw, sizeof(pw));
    } else if (strcmp(cmd, "pwd") == 0) {
        kprintf("%s\n", g_cwd);
    } else if (strcmp(cmd, "cd") == 0) {
        char p[VFS_PATH_MAX];
        resolve_abs(argc >= 2 ? argv[1] : auth_current_user()->home, p, sizeof(p));
        vfs_node_t *n = vfs_resolve(p);
        if (!n || n->type != VFS_DIR) kprintf("cd: %s: No such directory\n", p);
        else strlcpy(g_cwd, p, sizeof(g_cwd));
    } else if (strcmp(cmd, "ls") == 0) {
        char p[VFS_PATH_MAX];
        resolve_abs(argc >= 2 ? argv[1] : g_cwd, p, sizeof(p));
        vfs_node_t *n = vfs_resolve(p);
        if (!n) { kprintf("ls: %s: No such file or directory\n", p); }
        else if (n->type != VFS_DIR) {
            char mb[11]; fmt_mode(n->type, n->mode, mb);
            kprintf("%s %4u %6zu %s\n", mb, n->uid, n->size, n->name);
        } else {
            for (vfs_node_t *c = n->first_child; c; c = c->next_sibling) {
                char mb[11]; fmt_mode(c->type, c->mode, mb);
                kprintf("%s %4u %6zu %s%s\n", mb, c->uid, c->size, c->name,
                        c->type == VFS_DIR ? "/" : "");
            }
        }
    } else if (strcmp(cmd, "cat") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        vfs_node_t *n = vfs_resolve(p);
        if (!n) { kprintf("cat: %s: No such file\n", p); }
        else if (!vfs_check_perm(n, auth_current_uid(), auth_current_gid(), 4)) {
            audit_log(AUDIT_FS_SEC, auth_current_uid(), "Read denied: %s", p);
            kprintf("\x1b[91mcat: %s: Permission denied\x1b[0m\n", p);
        } else {
            char *buf = (char *)kmalloc(16384);
            if (buf) {
                ssize_t r = vfs_read_file(p, buf, 16383);
                if (r > 0) { buf[r] = '\0'; console_write(buf, (size_t)r); if (buf[r-1] != '\n') console_putc('\n'); }
                kfree(buf);
            }
        }
    } else if (strcmp(cmd, "echo") == 0) {
        for (int i = 1; i < argc; i++) {
            if (i > 1) console_putc(' ');
            console_puts(argv[i]);
        }
        console_putc('\n');
    } else if (strcmp(cmd, "touch") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        vfs_create_file(p, 0644, auth_current_uid(), auth_current_gid());
    } else if (strcmp(cmd, "mkdir") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        vfs_create_dir(p, 0755, auth_current_uid(), auth_current_gid());
    } else if (strcmp(cmd, "rm") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        int rc = vfs_unlink(p);
        if (rc != 0) kprintf("rm: failed (%d)\n", rc);
    } else if (strcmp(cmd, "cp") == 0 && argc >= 3) {
        char s[VFS_PATH_MAX], d[VFS_PATH_MAX];
        resolve_abs(argv[1], s, sizeof(s)); resolve_abs(argv[2], d, sizeof(d));
        int rc = vfs_copy(s, d);
        if (rc != 0) kprintf("cp: failed (%d)\n", rc);
    } else if (strcmp(cmd, "mv") == 0 && argc >= 3) {
        char s[VFS_PATH_MAX], d[VFS_PATH_MAX];
        resolve_abs(argv[1], s, sizeof(s)); resolve_abs(argv[2], d, sizeof(d));
        if (vfs_copy(s, d) == 0) vfs_unlink(s);
        else kprintf("mv: failed\n");
    } else if (strcmp(cmd, "stat") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        vfs_stat_t st;
        if (vfs_stat(p, &st) == 0) {
            char mb[11]; fmt_mode(st.type, st.mode, mb);
            kprintf("File: %s | Mode: %s (%o) | UID: %u | Size: %zu B\n", p, mb, st.mode, st.uid, st.size);
        } else kprintf("stat: not found\n");
    } else if (strcmp(cmd, "chmod") == 0 && argc >= 3) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[2], p, sizeof(p));
        uint32_t m = (uint32_t)strtoul_base(argv[1], NULL, 8);
        kprintf("%s\n", vfs_chmod(p, m) == 0 ? "Updated" : "Failed");
    } else if (strcmp(cmd, "chown") == 0 && argc >= 3) {
        if (!require_cap(CAP_FS_ADMIN, "chown")) goto done;
        char p[VFS_PATH_MAX]; resolve_abs(argv[2], p, sizeof(p));
        uid_t uid = (uid_t)atoi(argv[1]);
        kprintf("%s\n", vfs_chown(p, uid, uid) == 0 ? "Updated" : "Failed");
    } else if (strcmp(cmd, "tail") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        char *buf = (char *)kmalloc(16384);
        if (buf) {
            ssize_t r = vfs_read_file(p, buf, 16383);
            if (r > 0) {
                buf[r] = '\0';
                int nl = 0; ssize_t idx = r - 1;
                while (idx > 0 && nl < 10) { if (buf[idx - 1] == '\n') nl++; idx--; }
                console_puts(buf + idx);
                if (buf[r - 1] != '\n') console_putc('\n');
            }
            kfree(buf);
        }
    } else if (strcmp(cmd, "find") == 0) {
        char rootp[VFS_PATH_MAX];
        resolve_abs(argc >= 2 ? argv[1] : g_cwd, rootp, sizeof(rootp));
        vfs_node_t *root = vfs_resolve(rootp);
        if (!root || root->type != VFS_DIR) { kprintf("find: invalid dir\n"); }
        else {
            vfs_node_t *stack[64]; int sp = 0;
            stack[sp++] = root;
            while (sp > 0) {
                vfs_node_t *cur = stack[--sp];
                char fp[VFS_PATH_MAX]; vfs_get_full_path(cur, fp, sizeof(fp));
                kprintf("%s\n", fp);
                if (cur->type == VFS_DIR) {
                    for (vfs_node_t *c = cur->first_child; c && sp < 64; c = c->next_sibling) {
                        stack[sp++] = c;
                    }
                }
            }
        }
    } else if (strcmp(cmd, "hexdump") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        uint8_t *buf = (uint8_t *)kmalloc(512);
        if (buf) {
            ssize_t r = vfs_read_file(p, buf, 512);
            if (r > 0) print_hexdump(buf, (size_t)r);
            kfree(buf);
        }
    } else if (strcmp(cmd, "strings") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        uint8_t *buf = (uint8_t *)kmalloc(8192);
        if (buf) {
            ssize_t r = vfs_read_file(p, buf, 8192);
            char run[128]; int rlen = 0;
            for (ssize_t i = 0; i < r; i++) {
                if (isprint(buf[i])) {
                    if (rlen < 127) run[rlen++] = (char)buf[i];
                } else {
                    if (rlen >= 4) { run[rlen] = '\0'; kprintf("%s\n", run); }
                    rlen = 0;
                }
            }
            if (rlen >= 4) { run[rlen] = '\0'; kprintf("%s\n", run); }
            kfree(buf);
        }
    } else if (strcmp(cmd, "grep") == 0 && argc >= 3) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[2], p, sizeof(p));
        char *buf = (char *)kmalloc(16384);
        if (buf) {
            ssize_t r = vfs_read_file(p, buf, 16383);
            if (r > 0) {
                buf[r] = '\0';
                char *save = NULL;
                char *ln = strtok_r(buf, "\n", &save);
                while (ln) {
                    if (strstr(ln, argv[1])) kprintf("%s\n", ln);
                    ln = strtok_r(NULL, "\n", &save);
                }
            }
            kfree(buf);
        }
    } else if (strcmp(cmd, "wc") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        char *buf = (char *)kmalloc(16384);
        if (buf) {
            ssize_t r = vfs_read_file(p, buf, 16383);
            if (r >= 0) {
                int lines = 0, words = 0; bool inw = false;
                for (ssize_t i = 0; i < r; i++) {
                    if (buf[i] == '\n') lines++;
                    if (isspace((uint8_t)buf[i])) inw = false;
                    else if (!inw) { inw = true; words++; }
                }
                kprintf("%d lines, %d words, %zd bytes  %s\n", lines, words, r, p);
            }
            kfree(buf);
        }
    } else if (strcmp(cmd, "head") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        char *buf = (char *)kmalloc(16384);
        if (buf) {
            ssize_t r = vfs_read_file(p, buf, 16383);
            int nl = 0;
            for (ssize_t i = 0; i < r && nl < 10; i++) {
                console_putc(buf[i]);
                if (buf[i] == '\n') nl++;
            }
            kfree(buf);
        }
    } else if (strcmp(cmd, "ifconfig") == 0) {
        netif_t *n = net_default_if();
        if (argc >= 4 && strcmp(argv[1], "set") == 0) {
            if (!require_cap(CAP_NET_ADMIN, "ifconfig")) goto done;
            uint32_t ip = ip_parse(argv[2]);
            uint32_t gw = ip_parse(argv[3]);
            if (ip && gw) { n->ip = ip; n->gateway = gw; kprintf("Updated IP/GW.\n"); }
        } else {
            char ip[20], nm[20], gw[20], dns[20], mac[20];
            ip_format(n->ip, ip, sizeof(ip)); ip_format(n->netmask, nm, sizeof(nm));
            ip_format(n->gateway, gw, sizeof(gw)); ip_format(n->dns, dns, sizeof(dns));
            mac_format(n->mac, mac, sizeof(mac));
            kprintf("%s: flags=%s  MAC %s\n  inet %s  netmask %s  gateway %s  dns %s\n",
                    n->name, n->up ? "UP,RUNNING" : "DOWN", mac, ip, nm, gw, dns);
            kprintf("  RX: %llu pkts (%llu B)  TX: %llu pkts (%llu B)  FW_DROP: %llu  IDS: %llu\n",
                    (unsigned long long)n->rx_packets, (unsigned long long)n->rx_bytes,
                    (unsigned long long)n->tx_packets, (unsigned long long)n->tx_bytes,
                    (unsigned long long)n->fw_dropped, (unsigned long long)n->ids_alerts);
        }
    } else if (strcmp(cmd, "arp") == 0) {
        int cnt = 0;
        const arp_entry_t *tbl = arp_table(&cnt);
        for (int i = 0; i < cnt; i++) {
            if (!tbl[i].valid) continue;
            char ip[20], mac[20];
            ip_format(tbl[i].ip, ip, sizeof(ip)); mac_format(tbl[i].mac, mac, sizeof(mac));
            kprintf("  %-16s %s\n", ip, mac);
        }
    } else if (strcmp(cmd, "ping") == 0 && argc >= 2) {
        uint32_t ip = ip_parse(argv[1]);
        if (!ip && !dns_resolve(argv[1], &ip, 2000)) { kprintf("ping: cannot resolve %s\n", argv[1]); goto done; }
        char ips[20]; ip_format(ip, ips, sizeof(ips));
        int count = (argc >= 3) ? atoi(argv[2]) : 3;
        if (count < 1) count = 1;
        if (count > 10) count = 10;
        int ok = 0;
        for (int i = 1; i <= count; i++) {
            ping_result_t r;
            if (icmp_ping(ip, (uint16_t)i, 1200, &r)) {
                kprintf("64 bytes from %s: icmp_seq=%u ttl=%u time=%u ms\n", ips, r.seq, r.ttl, r.rtt_ms);
                ok++;
            } else {
                kprintf("Request timeout for icmp_seq=%d\n", i);
            }
            if (i < count) pit_sleep_ms(100);
        }
        kprintf("--- %s ping stats: %d/%d received ---\n", ips, ok, count);
    } else if (strcmp(cmd, "dns") == 0 && argc >= 2) {
        uint32_t ip = 0;
        if (dns_resolve(argv[1], &ip, 2500)) {
            char ips[20]; ip_format(ip, ips, sizeof(ips));
            kprintf("%s -> %s\n", argv[1], ips);
        } else kprintf("dns: lookup failed for %s\n", argv[1]);
    } else if (strcmp(cmd, "httpget") == 0 && argc >= 2) {
        uint32_t ip = ip_parse(argv[1]);
        if (!ip && !dns_resolve(argv[1], &ip, 2500)) { kprintf("httpget: resolve failed\n"); goto done; }
        uint16_t port = (argc >= 3) ? (uint16_t)atoi(argv[2]) : 80;
        const char *path = (argc >= 4) ? argv[3] : "/";
        char *resp = (char *)kmalloc(4096);
        if (resp) {
            int n = http_get(ip, argv[1], port, path, resp, 4096, 3000);
            if (n > 0) kprintf("%s\n", resp);
            else kprintf("httpget: error %d\n", n);
            kfree(resp);
        }
    } else if (strcmp(cmd, "nc") == 0 && argc >= 3) {
        uint32_t ip = ip_parse(argv[1]);
        if (!ip && !dns_resolve(argv[1], &ip, 2000)) { kprintf("nc: resolve failed\n"); goto done; }
        uint16_t port = (uint16_t)atoi(argv[2]);
        int c = tcp_connect(ip, port, 2000);
        if (c < 0) kprintf("nc: connect failed (%d)\n", c);
        else {
            kprintf("Connected to %s:%u\n", argv[1], port);
            if (argc >= 4) { tcp_send(c, argv[3], strlen(argv[3])); tcp_send(c, "\r\n", 2); }
            char buf[512];
            int n = tcp_recv(c, buf, sizeof(buf) - 1, 1000);
            if (n > 0) { buf[n] = '\0'; kprintf("%s\n", buf); }
            tcp_close(c);
        }
    } else if (strcmp(cmd, "ai") == 0) {
        if (argc < 2 || strcmp(argv[1], "status") == 0) {
            llm_config_t st; llm_get_status(&st);
            kprintf("Bastion AI | Mode: %s\n  Endpoint: http://%s:%u%s\n  Model: %s | Key: %s | Last: %s (%u ms)\n",
                    llm_mode_name(st.mode), st.host, st.port, st.path, st.model,
                    st.has_key ? "SET(in-RAM)" : "NONE",
                    st.last_ok ? "OK" : (st.last_error[0] ? st.last_error : "unused"),
                    st.last_latency_ms);
            kprintf("  Usage: ai <question> | ai explain | ai mode <bridge|ollama|openai> | ai model <name> | ai key <k|clear>\n");
        } else if (strcmp(argv[1], "mode") == 0 && argc >= 3) {
            if (strcmp(argv[2], "ollama") == 0) llm_set_mode(LLM_MODE_OLLAMA);
            else if (strcmp(argv[2], "openai") == 0) llm_set_mode(LLM_MODE_OPENAI);
            else llm_set_mode(LLM_MODE_BRIDGE);
            llm_config_t st; llm_get_status(&st);
            kprintf("AI mode set to %s (http://%s:%u%s)\n", llm_mode_name(st.mode), st.host, st.port, st.path);
        } else if (strcmp(argv[1], "model") == 0 && argc >= 3) {
            llm_set_model(argv[2]);
            kprintf("AI model set to %s\n", argv[2]);
        } else if (strcmp(argv[1], "key") == 0 && argc >= 3) {
            if (strcmp(argv[2], "clear") == 0) { llm_clear_api_key(); kprintf("AI session key cleared & zeroed.\n"); }
            else { llm_set_api_key(argv[2]); kprintf("AI session key stored in volatile RAM only (never written to disk).\n"); }
        } else if (strcmp(argv[1], "config") == 0 && argc >= 6) {
            uint32_t ip = ip_parse(argv[2]);
            llm_set_custom(ip, argv[2], (uint16_t)atoi(argv[3]), argv[4], argv[5]);
            kprintf("AI custom endpoint set: http://%s:%u%s (%s)\n", argv[2], (unsigned)atoi(argv[3]), argv[4], argv[5]);
        } else {
            char q[256]; q[0] = '\0';
            if (strcmp(argv[1], "explain") == 0) {
                strlcpy(q, "Summarize my BastionOS security status and suggest one improvement.", sizeof(q));
            } else {
                for (int i = 1; i < argc; i++) {
                    if (i > 1) strlcat(q, " ", sizeof(q));
                    strlcat(q, argv[i], sizeof(q));
                }
            }
            char *reply = (char *)kmalloc(1024);
            if (reply) {
                int rc = llm_ask(q, true, reply, 1024);
                if (rc > 0) kprintf("\x1b[96mBastion AI:\x1b[0m %s\n", reply);
                else kprintf("\x1b[93mBastion AI offline:\x1b[0m Start 'python3 tools/bastion_ai_bridge.py' or Ollama on host (err=%d).\n", rc);
                kfree(reply);
            }
        }
    } else if (strcmp(cmd, "netstat") == 0) {
        int cnt = 0; const tcp_conn_t *tc = tcp_get_conns(&cnt);
        for (int i = 0; i < cnt; i++) {
            if (!tc[i].used) continue;
            char ip[20]; ip_format(tc[i].remote_ip, ip, sizeof(ip));
            kprintf("TCP :%u -> %s:%u state=%d\n", tc[i].local_port, ip, tc[i].remote_port, tc[i].state);
        }
    } else if (strcmp(cmd, "fw") == 0) {
        cmd_fw(argc, argv);
    } else if (strcmp(cmd, "ids") == 0) {
        cmd_ids(argc, argv);
    } else if (strcmp(cmd, "sniff") == 0) {
        cmd_sniff(argc, argv);
    } else if (strcmp(cmd, "pcap") == 0) {
        if (!require_cap(CAP_NET_RAW, "pcap")) goto done;
        const char *outp = (argc >= 2) ? argv[1] : "/var/log/capture.pcap";
        char p[VFS_PATH_MAX]; resolve_abs(outp, p, sizeof(p));
        int sz = sniff_export_pcap(p);
        kprintf(sz >= 0 ? "Exported %d bytes (libpcap v2.4) to %s\n" : "pcap export failed (%d)\n", sz, p);
    } else if (strcmp(cmd, "scan") == 0 && argc >= 3) {
        if (!require_cap(CAP_NET_SCAN, "scan")) goto done;
        uint32_t ip = ip_parse(argv[1]);
        if (!ip && !dns_resolve(argv[1], &ip, 2000)) { kprintf("scan: resolve failed\n"); goto done; }
        uint16_t p1 = (uint16_t)atoi(argv[2]), p2 = p1;
        char *dash = strchr(argv[2], '-');
        if (dash) p2 = (uint16_t)atoi(dash + 1);
        if (p2 > p1 + 64) p2 = (uint16_t)(p1 + 64);
        scan_port_result_t res[32];
        int found = scan_tcp_range(ip, p1, p2, true, res, 32);
        kprintf("Scan %s ports %u-%u: %d open\n", argv[1], p1, p2, found);
        for (int i = 0; i < found; i++) {
            kprintf("  %5u/tcp  OPEN  %-10s %s\n", res[i].port, res[i].service, res[i].banner);
        }
    } else if (strcmp(cmd, "arpscan") == 0) {
        if (!require_cap(CAP_NET_SCAN, "arpscan")) goto done;
        netif_t *n = net_default_if();
        uint32_t ips[16]; uint8_t macs[16][6];
        int h1 = (argc >= 2) ? atoi(argv[1]) : 1;
        int h2 = (argc >= 3) ? atoi(argv[2]) : 10;
        int found = scan_arp_sweep(n->ip, (uint8_t)h1, (uint8_t)h2, ips, macs, 16);
        kprintf("ARP sweep .%d-.%d: %d live host(s)\n", h1, h2, found);
        for (int i = 0; i < found; i++) {
            char ib[20], mb[20]; ip_format(ips[i], ib, sizeof(ib)); mac_format(macs[i], mb, sizeof(mb));
            kprintf("  %-16s %s\n", ib, mb);
        }
    } else if (strcmp(cmd, "sha256") == 0 && argc >= 2) {
        uint8_t d[32]; char hx[65];
        sha256_hash(argv[1], strlen(argv[1]), d); hex_encode(d, 32, hx);
        kprintf("%s\n", hx);
    } else if (strcmp(cmd, "sha512") == 0 && argc >= 2) {
        uint8_t d[64]; char hx[129];
        sha512_hash(argv[1], strlen(argv[1]), d); hex_encode(d, 64, hx);
        kprintf("%s\n", hx);
    } else if (strcmp(cmd, "hmac") == 0 && argc >= 3) {
        uint8_t d[32]; char hx[65];
        hmac_sha256(argv[1], strlen(argv[1]), argv[2], strlen(argv[2]), d); hex_encode(d, 32, hx);
        kprintf("%s\n", hx);
    } else if (strcmp(cmd, "pbkdf2") == 0 && argc >= 4) {
        uint8_t dk[32]; char hx[65];
        pbkdf2_sha256(argv[1], strlen(argv[1]), argv[2], strlen(argv[2]), (uint32_t)atoi(argv[3]), dk, 32);
        hex_encode(dk, 32, hx);
        kprintf("%s\n", hx);
    } else if (strcmp(cmd, "aes256") == 0 && argc >= 3) {
        uint8_t key[32], nonce[16] = {0}, ct[128];
        char hx[260];
        sha256_hash(argv[1], strlen(argv[1]), key);
        size_t l = MIN(strlen(argv[2]), (size_t)128);
        aes256_ctr_crypt(key, nonce, (const uint8_t *)argv[2], ct, l);
        hex_encode(ct, l, hx);
        kprintf("%s\n", hx);
        secure_zero(key, sizeof(key));
    } else if (strcmp(cmd, "chacha20") == 0 && argc >= 3) {
        uint8_t key[32], nonce[12] = {0}, ct[128];
        char hx[260];
        sha256_hash(argv[1], strlen(argv[1]), key);
        size_t l = MIN(strlen(argv[2]), (size_t)128);
        chacha20_crypt(key, 1, nonce, (const uint8_t *)argv[2], ct, l);
        hex_encode(ct, l, hx);
        kprintf("%s\n", hx);
        secure_zero(key, sizeof(key));
    } else if (strcmp(cmd, "crc32") == 0 && argc >= 2) {
        kprintf("%08x\n", crc32_compute(argv[1], strlen(argv[1])));
    } else if (strcmp(cmd, "rand") == 0) {
        size_t n = (argc >= 2) ? (size_t)atoi(argv[1]) : 16;
        if (n < 1) n = 1;
        if (n > 64) n = 64;
        uint8_t buf[64]; char hx[130];
        csprng_bytes(buf, n); hex_encode(buf, n, hx);
        kprintf("%s\n", hx);
    } else if (strcmp(cmd, "base64") == 0 && argc >= 3) {
        if (strcmp(argv[1], "enc") == 0) {
            char out[256];
            base64_encode((const uint8_t *)argv[2], strlen(argv[2]), out, sizeof(out));
            kprintf("%s\n", out);
        } else {
            uint8_t out[256];
            int n = base64_decode(argv[2], out, sizeof(out) - 1);
            if (n >= 0) { out[n] = '\0'; kprintf("%s\n", (char *)out); }
            else kprintf("base64: invalid input\n");
        }
    } else if (strcmp(cmd, "vault") == 0) {
        if (!require_cap(CAP_CRYPTO_KEY, "vault")) goto done;
        if (argc >= 5 && strcmp(argv[1], "seal") == 0) {
            char p[VFS_PATH_MAX]; resolve_abs(argv[2], p, sizeof(p));
            int rc = vault_seal(p, argv[3], (const uint8_t *)argv[4], strlen(argv[4]));
            if (rc == 0) kprintf("Vault sealed (ChaCha20-Poly1305 AEAD): %s\n", p);
            else kprintf("vault seal error %d\n", rc);
        } else if (argc >= 4 && strcmp(argv[1], "open") == 0) {
            char p[VFS_PATH_MAX]; resolve_abs(argv[2], p, sizeof(p));
            uint8_t pt[2048]; size_t plen = 0;
            int rc = vault_open(p, argv[3], pt, sizeof(pt) - 1, &plen);
            if (rc == 0) { pt[plen] = '\0'; kprintf("SECRET: %s\n", (char *)pt); secure_zero(pt, plen); }
            else kprintf("\x1b[91mVault authentication/decrypt failed (%d)\x1b[0m\n", rc);
        } else {
            kprintf("Usage: vault seal <file> <pass> <secret> | vault open <file> <pass>\n");
        }
    } else if (strcmp(cmd, "pwstrength") == 0 && argc >= 2) {
        pw_strength_t s; pw_evaluate(argv[1], &s);
        kprintf("Score: %d/100 | Entropy: %d bits | Rating: %s | Crack est: %s%s\n",
                s.score, s.entropy_bits, s.rating, s.crack_time,
                s.is_common ? " [COMMON!]" : "");
    } else if (strcmp(cmd, "hashaudit") == 0 && argc >= 2) {
        char found[64]; uint32_t tested = 0;
        if (hash_dict_audit(argv[1], found, sizeof(found), &tested)) {
            kprintf("\x1b[91mMATCH FOUND\x1b[0m after %u tries: '%s'\n", tested, found);
        } else {
            kprintf("\x1b[92mNot found\x1b[0m in built-in wordlist (%u tested)\n", tested);
        }
    } else if (strcmp(cmd, "fim") == 0) {
        if (argc >= 2 && strcmp(argv[1], "init") == 0) {
            kprintf("FIM baseline updated (%d files hashed)\n", sec_fim_baseline());
        } else {
            int bad = sec_fim_verify(true);
            kprintf("FIM result: %d mismatch(es)\n", bad);
        }
    } else if (strcmp(cmd, "audit") == 0) {
        if (!require_cap(CAP_AUDIT_READ, "audit")) goto done;
        if (argc >= 2 && strcmp(argv[1], "verify") == 0) {
            uint64_t checked = 0, bad_seq = 0;
            bool ok = audit_verify_chain(&checked, &bad_seq);
            kprintf("Audit SHA-256 Chain: %s (checked=%llu bad_seq=%llu)\n",
                    ok ? "\x1b[92mVALID\x1b[0m" : "\x1b[91mTAMPERED!\x1b[0m",
                    (unsigned long long)checked, (unsigned long long)bad_seq);
        } else if (argc >= 2 && strcmp(argv[1], "tampertest") == 0) {
            audit_debug_tamper_test(0);
            uint64_t checked = 0, bad_seq = 0;
            bool ok = audit_verify_chain(&checked, &bad_seq);
            kprintf("Post-tamper verify: %s (detected at seq=%llu)\n",
                    ok ? "MISSED" : "\x1b[92mTAMPER DETECTED!\x1b[0m", (unsigned long long)bad_seq);
        } else {
            uint64_t n = audit_count();
            uint64_t start = (n > 20) ? (n - 20) : 0;
            for (uint64_t i = start; i < n; i++) {
                const audit_entry_t *e = audit_get_entry(i);
                char h8[17]; hex_encode(e->entry_hash, 8, h8);
                kprintf("#%-4llu [%-9s] uid=%-4u %s  (%s..)\n",
                        (unsigned long long)e->seq, audit_type_name(e->type), e->uid, e->message, h8);
            }
        }
    } else if (strcmp(cmd, "hardening") == 0) {
        sec_hardening_report(true);
    } else if (strcmp(cmd, "selftest") == 0) {
        kernel_selftest_all(true);
    } else if (strcmp(cmd, "usertest") == 0) {
        run_user_elf("/bin/hello");
        run_user_elf("/bin/capdrop");
        run_user_elf("/bin/fault");
    } else if (strcmp(cmd, "exec") == 0 && argc >= 2) {
        char p[VFS_PATH_MAX]; resolve_abs(argv[1], p, sizeof(p));
        run_user_elf(p);
    } else if (strcmp(cmd, "secinfo") == 0) {
        char tmp[512];
        ssize_t n = vfs_read_file("/proc/security", tmp, sizeof(tmp) - 1);
        if (n > 0) { tmp[n] = '\0'; console_puts(tmp); }
    } else if (strcmp(cmd, "desktop") == 0 || strcmp(cmd, "gui") == 0) {
        extern void desktop_main(void);
        desktop_main();
        return;
    } else if (strcmp(cmd, "logout") == 0) {
        /* Handled by caller */
        auth_switch_user("guest");
    } else {
        kprintf("bastionsh: command not found: %s (type 'help')\n", cmd);
    }

done:
    if (cap_buf) {
        console_set_output_capture(NULL, 0, NULL);
        if (cap_len > 0) vfs_write_file(redir_path, cap_buf, cap_len, append);
        kfree(cap_buf);
    }
}

static void execute_line(char *line) {
    char *save = NULL;
    char *seg = strtok_r(line, ";", &save);
    while (seg) {
        dispatch_single(seg);
        seg = strtok_r(NULL, ";", &save);
    }
}

void shell_exec_line(const char *cmd) {
    char buf[SHELL_MAX_LINE];
    strlcpy(buf, cmd, sizeof(buf));
    execute_line(buf);
}

static void do_login(void) {
    kprintf("\x1b[36m--------------------------------------------------------------------\x1b[0m\n");
    kprintf("  \x1b[1mLive Accounts:\x1b[0m secops / bastion  |  analyst / analyst  |  guest / guest\n");
    kprintf("  \x1b[90m(Elevated admin: 'su root' password 'bastion-root')\x1b[0m\n");
    kprintf("\x1b[36m--------------------------------------------------------------------\x1b[0m\n");

    char user[32], pw[64], err[64];
    for (;;) {
        kprintf("\nbastion login: ");
        int ulen = read_line(user, sizeof(user), false, false);
        if (ulen <= 0) continue;
        kprintf("Password: ");
        read_line(pw, sizeof(pw), true, false);
        if (auth_verify_password(user, pw, err, sizeof(err))) {
            secure_zero(pw, sizeof(pw));
            auth_switch_user(user);
            strlcpy(g_cwd, auth_current_user()->home, sizeof(g_cwd));
            console_update_status();
            kprintf("\x1b[92mWelcome, %s!\x1b[0m Type 'help' for commands or 'selftest' to verify all subsystems.\n\n", user);
            return;
        }
        secure_zero(pw, sizeof(pw));
        kprintf("\x1b[91m%s\x1b[0m\n", err);
    }
}

void shell_main(bool autologin_secops) {
    if (autologin_secops) {
        auth_switch_user("secops");
        strlcpy(g_cwd, "/home/secops", sizeof(g_cwd));
        console_update_status();
    } else {
        do_login();
    }

    char line[SHELL_MAX_LINE];
    for (;;) {
        const user_account_t *u = auth_current_user();
        const char *uname = u ? u->username : "user";
        kprintf("\x1b[%sm%s@bastion\x1b[0m:\x1b[94m%s\x1b[0m%c ",
                (u && u->uid == 0) ? "91" : "92",
                uname, g_cwd, (u && u->uid == 0) ? '#' : '$');
        int r = read_line(line, sizeof(line), false, true);
        if (r == -2 || r <= 0) continue;
        if (strcmp(line, "logout") == 0) {
            do_login();
            continue;
        }
        execute_line(line);
        console_update_status();
    }
}
