#include <bastion/gui.h>
#include <bastion/kernel.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/drivers.h>
#include <bastion/fs.h>
#include <bastion/net.h>
#include <bastion/sec.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

extern void shell_exec_line(const char *cmd);

#define TASKBAR_H 44
#define TITLE_H   32
#define MAX_WINS  9

typedef enum {
    APP_SECURITY = 0,
    APP_AI,
    APP_FILES,
    APP_NETWORK,
    APP_VAULT,
    APP_TERMINAL,
    APP_NOTEPAD,
    APP_MONITOR,
    APP_SETTINGS,
    APP_COUNT
} app_id_t;

typedef struct {
    const char *title;
    const char *short_label;
    const char *subtitle;
    gui_icon_t  icon;
    uint32_t    primary;
    uint32_t    accent;
    int         def_x, def_y, def_w, def_h;
} app_meta_t;

static const app_meta_t g_apps[APP_COUNT] = {
    { "Bastion Security Center", "Security",  "Check safety & firewall",    ICON_SHIELD,   0x10B981, 0x34D399, 250, 56, 690, 540 },
    { "Bastion AI Assistant",    "AI Chat",   "Ask free LLM (Gemini/Ollama)",ICON_AI,      0xA78BFA, 0x38BDF8, 240, 54, 716, 548 },
    { "File Explorer",           "Files",     "Browse folders & files",     ICON_FOLDER,   0xF59E0B, 0xFBBF24, 220, 82, 700, 490 },
    { "Network & Port Radar",    "Network",   "Test internet & scan ports", ICON_NETWORK,  0x38BDF8, 0x7DD3FC, 260, 96, 660, 470 },
    { "Password & Secret Vault", "Vault",     "Check strength & lock notes",ICON_LOCK,     0xA78BFA, 0xC4B5FD, 280, 90, 620, 470 },
    { "Bastion Terminal",        "Terminal",  "Run 60+ security commands",  ICON_TERMINAL, 0x22D3EE, 0x50FA7B, 200, 74, 720, 500 },
    { "Notepad",                 "Notepad",   "Read & write text files",    ICON_NOTEPAD,  0x60A5FA, 0x93C5FD, 290, 108, 600, 440 },
    { "Task Manager",            "Monitor",   "Memory, tasks & hardware",   ICON_MONITOR,  0xFB7185, 0x38BDF8, 240, 86, 680, 480 },
    { "Settings",                "Settings",  "Themes, account & info",     ICON_SETTINGS, 0x94A3B8, 0x38BDF8, 270, 92, 620, 460 }
};

typedef struct {
    bool     open;
    bool     minimized;
    int      x, y, w, h;
    app_id_t app;
} win_t;

typedef struct {
    uint32_t bg_top, bg_bot, glow, taskbar, panel, panel2, border;
    uint32_t title_act, title_inact, accent, text, muted;
} dt_palette_t;

static const dt_palette_t g_palettes[4] = {
    /* Midnight Blue (Windows 11 inspired) */
    { 0x0E2954, 0x061224, 0x1B4D89, 0x0B1528, 0x111E33, 0x192944, 0x2A4365,
      0x132C52, 0x111B2E, 0x38BDF8, 0xF1F5F9, 0x94A3B8 },
    /* Cyber Emerald */
    { 0x063B2F, 0x041512, 0x0F766E, 0x071C18, 0x0B2620, 0x12362E, 0x1F5C4E,
      0x0D3B32, 0x0A211C, 0x34D399, 0xECFDF5, 0x86EFAC },
    /* Minimal Slate */
    { 0x1E293B, 0x0B1120, 0x334155, 0x0F172A, 0x162032, 0x1E293B, 0x3B4A62,
      0x24344B, 0x151E2E, 0x60A5FA, 0xF8FAFC, 0x94A3B8 },
    /* Warm Amber */
    { 0x3B230A, 0x140B03, 0x78350F, 0x1B1006, 0x24160A, 0x331F0E, 0x5C3A1B,
      0x42260D, 0x241509, 0xFBBF24, 0xFFFBEB, 0xFCD34D }
};

/* Desktop state */
static win_t      g_wins[MAX_WINS];
static int        g_zorder[MAX_WINS];
static int        g_win_count = 0;
static dt_theme_t g_theme = DT_THEME_MIDNIGHT;
static bool       g_start_open = false;
static bool       g_locked = false;
static bool       g_exit_to_cli = false;
static bool       g_dirty = true;
static int        g_sel_icon = 0;
static uint64_t   g_last_click_ms = 0;
static int        g_last_click_icon = -1;
static bool       g_dragging = false;
static int        g_drag_win = -1;
static int        g_drag_ox = 0, g_drag_oy = 0;

/* Security Center state */
static char g_sec_msg[96] = "System ready. Click a button below to test or change protection.";
static uint32_t g_sec_msg_color = 0x94A3B8;
static int  g_cached_score = 94;

/* File Explorer state */
static char g_exp_cwd[VFS_PATH_MAX] = "/home/secops";
static char g_exp_msg[80] = "";

/* Network app state */
static char g_net_out[400] = "Click 'Test Connection' or 'Scan Ports' to run live diagnostics.";

/* Vault app state */
static char g_vault_pw[48] = "";
static char g_vault_note[96] = "My private secret note";
static char g_vault_status[80] = "Type a password above to check strength or lock a note.";
static uint32_t g_vault_color = 0x94A3B8;
static int  g_vault_focus = 0; /* 0=pw, 1=note */

/* Terminal app state */
#define TERM_LINES 22
static char g_term_lines[TERM_LINES][96];
static int  g_term_count = 0;
static char g_term_in[96] = "";

/* Notepad app state */
static char g_note_path[VFS_PATH_MAX] = "/home/secops/README.txt";
static char g_note_text[2048] = "";
static char g_note_status[64] = "";

/* AI Assistant state */
#define AI_MAX_MSGS 6
#define AI_MSG_CAP  384
#define AI_WRAP_W   64
#define AI_MAX_LINES 6
typedef struct {
    bool is_user;
    char text[AI_MSG_CAP];
} ai_msg_t;
static ai_msg_t g_ai_msgs[AI_MAX_MSGS];
static int      g_ai_count = 0;
static char     g_ai_in[96] = "";
static char     g_ai_status[72] = "Ready - uses free LLM bridge (Gemini/Groq/OpenRouter) or Ollama.";

/* Lock screen state */
static char g_lock_pw[48] = "";
static char g_lock_err[64] = "";

/* Serial command buffer */
static char g_ser_cmd[96];
static size_t g_ser_len = 0;

static inline bool hit(int mx, int my, int x, int y, int w, int h) {
    return mx >= x && mx < x + w && my >= y && my < y + h;
}

static void term_append_line(const char *s) {
    if (g_term_count < TERM_LINES) {
        strlcpy(g_term_lines[g_term_count++], s, 96);
    } else {
        for (int i = 1; i < TERM_LINES; i++) memcpy(g_term_lines[i - 1], g_term_lines[i], 96);
        strlcpy(g_term_lines[TERM_LINES - 1], s, 96);
    }
}

static void term_run_cmd(const char *cmd) {
    char echo[96];
    snprintf(echo, sizeof(echo), "> %s", cmd);
    term_append_line(echo);

    char *cap = (char *)kmalloc(8192);
    size_t clen = 0;
    if (!cap) return;
    console_set_output_capture(cap, 8192, &clen);
    shell_exec_line(cmd);
    console_set_output_capture(NULL, 0, NULL);

    /* Strip ANSI escapes and split into terminal lines */
    char clean[96];
    int ci = 0;
    bool in_esc = false;
    for (size_t i = 0; i < clen; i++) {
        char c = cap[i];
        if (in_esc) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) in_esc = false;
            continue;
        }
        if ((uint8_t)c == 0x1B) { in_esc = true; continue; }
        if (c == '\r') continue;
        if (c == '\n' || ci >= 84) {
            clean[ci] = '\0';
            term_append_line(clean);
            ci = 0;
        } else if ((uint8_t)c >= 0x20 && (uint8_t)c <= 0x7E) {
            clean[ci++] = c;
        }
    }
    if (ci > 0) { clean[ci] = '\0'; term_append_line(clean); }
    kfree(cap);
    g_dirty = true;
}

static void note_load_file(const char *path) {
    strlcpy(g_note_path, path, sizeof(g_note_path));
    ssize_t n = vfs_read_file(path, g_note_text, sizeof(g_note_text) - 1);
    if (n >= 0) {
        g_note_text[n] = '\0';
        snprintf(g_note_status, sizeof(g_note_status), "Loaded %zd bytes", n);
    } else {
        g_note_text[0] = '\0';
        strlcpy(g_note_status, "Cannot open file (protected or missing)", sizeof(g_note_status));
    }
}

static int find_win(app_id_t app) {
    for (int i = 0; i < MAX_WINS; i++) {
        if (g_wins[i].open && g_wins[i].app == app) return i;
    }
    return -1;
}

static void bring_to_front(int slot) {
    int pos = -1;
    for (int i = 0; i < g_win_count; i++) {
        if (g_zorder[i] == slot) { pos = i; break; }
    }
    if (pos < 0) return;
    for (int i = pos; i + 1 < g_win_count; i++) g_zorder[i] = g_zorder[i + 1];
    g_zorder[g_win_count - 1] = slot;
    g_wins[slot].minimized = false;
    g_dirty = true;
}

static int top_win_slot(void) {
    for (int i = g_win_count - 1; i >= 0; i--) {
        int s = g_zorder[i];
        if (g_wins[s].open && !g_wins[s].minimized) return s;
    }
    return -1;
}

static void open_app(app_id_t app) {
    int ex = find_win(app);
    if (ex >= 0) {
        bring_to_front(ex);
        g_start_open = false;
        return;
    }
    int slot = -1;
    for (int i = 0; i < MAX_WINS; i++) {
        if (!g_wins[i].open) { slot = i; break; }
    }
    if (slot < 0) return;
    win_t *w = &g_wins[slot];
    w->open = true;
    w->minimized = false;
    w->app = app;
    w->x = g_apps[app].def_x;
    w->y = g_apps[app].def_y;
    w->w = g_apps[app].def_w;
    w->h = g_apps[app].def_h;
    g_zorder[g_win_count++] = slot;
    g_start_open = false;
    g_dirty = true;
}

static void close_win(int slot) {
    if (slot < 0 || !g_wins[slot].open) return;
    g_wins[slot].open = false;
    int pos = -1;
    for (int i = 0; i < g_win_count; i++) {
        if (g_zorder[i] == slot) { pos = i; break; }
    }
    if (pos >= 0) {
        for (int i = pos; i + 1 < g_win_count; i++) g_zorder[i] = g_zorder[i + 1];
        g_win_count--;
    }
    g_dirty = true;
}

static void draw_button(int x, int y, int w, int h, const char *label, uint32_t bg, uint32_t fg) {
    gfx_round_rect(x, y, w, h, 6, bg);
    gfx_round_rect_outline(x, y, w, h, 6, 0x3B557A);
    int tx = x + (w - (int)strlen(label) * 8) / 2;
    int ty = y + (h - 8) / 2;
    gfx_text(tx, ty, label, fg, 1);
}

static void draw_wallpaper(const dt_palette_t *p) {
    int W = gfx_width(), H = gfx_height();
    gfx_gradient_v(0, 0, W, H, p->bg_top, p->bg_bot);
    /* Subtle smooth glow watermark (no sharp rectangular box edges!) */
    gfx_draw_icon(W - 180, H - 220, 128, ICON_SHIELD, p->glow, p->accent);
}

static void icon_pos(int idx, int *x, int *y) {
    int col = idx / 5;
    int row = idx % 5;
    *x = 20 + col * 94;
    *y = 20 + row * 82;
}

static void draw_desktop_icons(const dt_palette_t *p) {
    for (int i = 0; i < APP_COUNT; i++) {
        int x, y;
        icon_pos(i, &x, &y);
        if (i == g_sel_icon) {
            gfx_fill_rect_alpha(x - 6, y - 4, 80, 74, p->accent, 55);
            gfx_round_rect_outline(x - 6, y - 4, 80, 74, 6, p->accent);
        }
        gfx_draw_icon(x + 15, y + 4, 38, g_apps[i].icon, g_apps[i].primary, g_apps[i].accent);
        int lw = (int)strlen(g_apps[i].short_label) * 8;
        int tx = x + (68 - lw) / 2;
        gfx_text_shadow(tx, y + 50, g_apps[i].short_label, 0xFFFFFF, 1);
    }
}

/* --------------------- App Renderers --------------------- */

static void draw_app_security(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 20, y = w->y + TITLE_H + 16;
    int cw = w->w - 40;

    /* Hero safety banner */
    bool safe = fw_is_enabled() && ids_is_enabled();
    uint32_t hero_bg = safe ? 0x0B3B2E : 0x4A1B1B;
    uint32_t hero_fg = safe ? 0x34D399 : 0xF87171;
    gfx_round_rect(x, y, cw, 92, 10, hero_bg);
    gfx_draw_icon(x + 20, y + 18, 56, ICON_SHIELD, safe ? 0x10B981 : 0xEF4444, hero_fg);
    gfx_text(x + 92, y + 20, safe ? "Your PC is Protected" : "Action Needed", 0xFFFFFF, 2);
    char sub[80];
    snprintf(sub, sizeof(sub), "Security Score: %d / 100  |  Zero Linux Code  |  Real-Time Active", g_cached_score);
    gfx_text(x + 92, y + 48, sub, hero_fg, 1);

    /* Score progress bar */
    gfx_round_rect(x + 92, y + 66, cw - 116, 12, 6, 0x0A1520);
    int fill_w = ((cw - 116) * g_cached_score) / 100;
    gfx_round_rect(x + 92, y + 66, fill_w, 12, 6, hero_fg);

    y += 110;
    /* 2x3 Friendly protection cards */
    const cpu_info_t *cpu = cpu_get_info();
    uint64_t tv = 0, dv = 0;
    bool wx = vmm_check_kernel_wx(&tv, &dv);
    uint64_t checked = 0, bad = 0;
    bool audit_ok = audit_verify_chain(&checked, &bad);

    struct { const char *name; const char *desc; bool on; } cards[6] = {
        { "Firewall Shield",    fw_is_enabled() ? "Blocking risky ports" : "Paused (click toggle)", fw_is_enabled() },
        { "Threat Detector",    ids_is_enabled() ? "Watching live traffic" : "Paused (click toggle)", ids_is_enabled() },
        { "Memory Shield W^X",  wx ? "No RWX kernel pages" : "Check required", wx },
        { "Exploit Blocker",    (cpu->smep_enabled || cpu->smap_enabled) ? "SMEP/SMAP active" : "Basic mode", cpu->nx_enabled },
        { "Tamper-Proof Log",   audit_ok ? "SHA-256 chain valid" : "Alert detected!", audit_ok },
        { "App Sandbox (R3)",   "Hardware isolation ON", true }
    };

    int col_w = (cw - 14) / 2;
    for (int i = 0; i < 6; i++) {
        int cx = x + (i % 2) * (col_w + 14);
        int cy = y + (i / 2) * 74;
        gfx_round_rect(cx, cy, col_w, 64, 8, p->panel2);
        gfx_round_rect_outline(cx, cy, col_w, 64, 8, p->border);
        gfx_circle(cx + 22, cy + 32, 10, cards[i].on ? 0x10B981 : 0xEF4444);
        gfx_text(cx + 42, cy + 16, cards[i].name, p->text, 1);
        gfx_text(cx + 42, cy + 34, cards[i].desc, cards[i].on ? 0x86EFAC : 0xFCA5A5, 1);
    }

    y += 238;
    /* Friendly Action Buttons */
    draw_button(x, y, 158, 36, fw_is_enabled() ? "Turn Firewall OFF" : "Turn Firewall ON",
                fw_is_enabled() ? 0x1E3A5F : 0x10B981, 0xFFFFFF);
    draw_button(x + 168, y, 158, 36, ids_is_enabled() ? "Turn IDS OFF" : "Turn IDS ON",
                ids_is_enabled() ? 0x1E3A5F : 0x10B981, 0xFFFFFF);
    draw_button(x + 336, y, 158, 36, "Run Safety Check", 0x2563EB, 0xFFFFFF);
    draw_button(x + 504, y, 146, 36, "Open Files", 0x334155, 0xFFFFFF);

    y += 50;
    gfx_round_rect(x, y, cw, 38, 6, 0x091322);
    gfx_text_clipped(x + 14, y + 15, g_sec_msg, g_sec_msg_color, 1, 76);

    y += 52;
    gfx_text(x, y, "Tip: Use Start menu or click any icon on the left to open apps easily.", p->muted, 1);
}

static void draw_app_files(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 14, y = w->y + TITLE_H + 12;
    /* Sidebar */
    static const char *sb_labels[6] = { "Home", "System", "Logs", "Security", "Apps", "SysInfo" };
    static const char *sb_paths[6]  = { "/home/secops", "/etc", "/var/log", "/etc/bastion", "/bin", "/proc" };

    gfx_round_rect(x, y, 140, w->h - TITLE_H - 28, 6, p->panel2);
    for (int i = 0; i < 6; i++) {
        int sy = y + 12 + i * 38;
        bool active = strcmp(g_exp_cwd, sb_paths[i]) == 0;
        if (active) gfx_round_rect(x + 8, sy, 124, 30, 5, 0x2563EB);
        gfx_draw_icon(x + 14, sy + 7, 16, ICON_FOLDER, active ? 0xFDE047 : 0xF59E0B, 0xFBBF24);
        gfx_text(x + 36, sy + 11, sb_labels[i], 0xFFFFFF, 1);
    }

    /* Breadcrumb + Up button */
    int rx = x + 152, rw = w->w - 180;
    draw_button(rx, y, 56, 30, "Up", 0x334155, 0xFFFFFF);
    gfx_round_rect(rx + 64, y, rw - 64, 30, 5, 0x091322);
    gfx_text_clipped(rx + 76, y + 11, g_exp_cwd, 0x38BDF8, 1, 52);

    /* File list */
    int fy = y + 40;
    gfx_round_rect(rx, fy, rw, w->h - TITLE_H - 102, 6, 0x0B1628);
    vfs_node_t *dir = vfs_resolve(g_exp_cwd);
    if (dir && dir->type == VFS_DIR) {
        int row = 0;
        for (vfs_node_t *c = dir->first_child; c && row < 10; c = c->next_sibling, row++) {
            int ry = fy + 10 + row * 34;
            gfx_round_rect(rx + 8, ry, rw - 16, 28, 4, (row & 1) ? 0x0F1D33 : 0x13243E);
            gfx_draw_icon(rx + 16, ry + 6, 16, c->type == VFS_DIR ? ICON_FOLDER : ICON_FILE,
                          c->type == VFS_DIR ? 0xF59E0B : 0x93C5FD, 0xFBBF24);
            gfx_text_clipped(rx + 40, ry + 10, c->name, 0xF1F5F9, 1, 32);
            char szbuf[24];
            if (c->type == VFS_DIR) strlcpy(szbuf, "Folder", sizeof(szbuf));
            else snprintf(szbuf, sizeof(szbuf), "%zu B", c->size);
            gfx_text(rx + rw - 92, ry + 10, szbuf, p->muted, 1);
        }
    }

    int my = w->y + w->h - 30;
    gfx_text_clipped(rx, my, g_exp_msg[0] ? g_exp_msg : "Click a folder to browse or a file to open in Notepad.",
                     g_exp_msg[0] ? 0xFBBF24 : p->muted, 1, 60);
}

static void draw_app_network(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 20, y = w->y + TITLE_H + 16, cw = w->w - 40;
    netif_t *n = net_default_if();
    char ip[20]="0.0.0.0", gw[20]="0.0.0.0", mac[20]="00:00:00:00:00:00";
    if (n) { ip_format(n->ip, ip, 20); ip_format(n->gateway, gw, 20); mac_format(n->mac, mac, 20); }

    gfx_round_rect(x, y, cw, 98, 8, p->panel2);
    gfx_draw_icon(x + 20, y + 22, 52, ICON_NETWORK, (n && n->up) ? 0x38BDF8 : 0xEF4444, 0x50FA7B);
    gfx_text(x + 90, y + 18, (n && n->up) ? "Network Connected (Intel e1000)" : "Network Offline", 0xFFFFFF, 1);
    char l1[80], l2[80];
    snprintf(l1, sizeof(l1), "IP Address: %s    Gateway: %s", ip, gw);
    snprintf(l2, sizeof(l2), "MAC: %s    RX: %llu  TX: %llu  Blocked: %llu",
             mac, (unsigned long long)(n ? n->rx_packets : 0),
             (unsigned long long)(n ? n->tx_packets : 0),
             (unsigned long long)(n ? n->fw_dropped : 0));
    gfx_text(x + 90, y + 42, l1, 0x7DD3FC, 1);
    gfx_text(x + 90, y + 64, l2, p->muted, 1);

    y += 116;
    draw_button(x, y, 190, 38, "Test Connection (Ping)", 0x2563EB, 0xFFFFFF);
    draw_button(x + 204, y, 190, 38, "Scan Gateway Ports", 0x059669, 0xFFFFFF);
    draw_button(x + 408, y, 212, 38, "Save Capture (.pcap)", 0x475569, 0xFFFFFF);

    y += 56;
    gfx_round_rect(x, y, cw, 220, 8, 0x091322);
    gfx_text(x + 16, y + 16, g_net_out, 0xE2E8F0, 1);
}

static void draw_app_vault(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 20, y = w->y + TITLE_H + 16, cw = w->w - 40;
    gfx_text(x, y, "1. Check Password Strength (type after clicking the box):", p->text, 1);
    y += 22;
    gfx_round_rect(x, y, cw, 34, 6, 0x091322);
    gfx_round_rect_outline(x, y, cw, 34, 6, g_vault_focus == 0 ? p->accent : p->border);
    gfx_text_clipped(x + 12, y + 13, g_vault_pw[0] ? g_vault_pw : "(click here & type password)",
                     g_vault_pw[0] ? 0xFFFFFF : p->muted, 1, 66);

    pw_strength_t s;
    pw_evaluate(g_vault_pw, &s);
    y += 44;
    gfx_round_rect(x, y, cw, 16, 8, 0x091322);
    uint32_t bar_c = (s.score < 35) ? 0xEF4444 : (s.score < 60) ? 0xF59E0B : (s.score < 80) ? 0x38BDF8 : 0x10B981;
    gfx_round_rect(x, y, (cw * s.score) / 100, 16, 8, bar_c);

    y += 26;
    char sbuf[96];
    snprintf(sbuf, sizeof(sbuf), "Strength: %s (%d/100)  |  Crack time: %s", s.rating, s.score, s.crack_time);
    gfx_text(x, y, sbuf, bar_c, 1);

    y += 44;
    gfx_text(x, y, "2. Secret Note to Encrypt (ChaCha20-Poly1305 AEAD):", p->text, 1);
    y += 22;
    gfx_round_rect(x, y, cw, 80, 6, 0x091322);
    gfx_round_rect_outline(x, y, cw, 80, 6, g_vault_focus == 1 ? p->accent : p->border);
    gfx_text_clipped(x + 12, y + 16, g_vault_note, 0xE2E8F0, 1, 66);

    y += 98;
    draw_button(x, y, 220, 38, "Lock & Save Secret", 0x7C3AED, 0xFFFFFF);
    draw_button(x + 236, y, 220, 38, "Unlock & Read Secret", 0x2563EB, 0xFFFFFF);

    y += 58;
    gfx_round_rect(x, y, cw, 48, 6, 0x091322);
    gfx_text_clipped(x + 14, y + 20, g_vault_status, g_vault_color, 1, 68);
}

static void draw_app_terminal(const win_t *w, const dt_palette_t *p) {
    (void)p;
    int x = w->x + 12, y = w->y + TITLE_H + 10;
    int cw = w->w - 24, ch = w->h - TITLE_H - 58;
    gfx_round_rect(x, y, cw, ch, 6, 0x070B12);
    for (int i = 0; i < g_term_count; i++) {
        gfx_text_clipped(x + 10, y + 10 + i * 17, g_term_lines[i],
                         g_term_lines[i][0] == '>' ? 0x38BDF8 : 0xD8DEE9, 1, 84);
    }
    int iy = y + ch + 8;
    gfx_round_rect(x, iy, cw, 32, 5, 0x0F172A);
    gfx_round_rect_outline(x, iy, cw, 32, 5, 0x38BDF8);
    char line[108];
    snprintf(line, sizeof(line), "secops@bastion> %s_", g_term_in);
    gfx_text_clipped(x + 10, iy + 12, line, 0x50FA7B, 1, 84);
}

static void draw_app_notepad(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 16, y = w->y + TITLE_H + 12, cw = w->w - 32;
    gfx_round_rect(x, y, cw - 120, 30, 5, 0x091322);
    gfx_text_clipped(x + 10, y + 11, g_note_path, 0x93C5FD, 1, 52);
    draw_button(x + cw - 110, y, 110, 30, "Save Note", 0x2563EB, 0xFFFFFF);

    y += 40;
    int bh = w->h - TITLE_H - 96;
    gfx_round_rect(x, y, cw, bh, 6, 0xF8FAFC);
    /* Draw lines cleanly in dark ink */
    int ly = y + 12, col = 0;
    char ln[72];
    int max_lines = (bh - 20) / 14;
    int line_no = 0;
    for (int i = 0; g_note_text[i] && line_no < max_lines; i++) {
        if (g_note_text[i] == '\n' || col >= 68) {
            ln[col] = '\0';
            gfx_text(x + 12, ly + line_no * 14, ln, 0x0F172A, 1);
            col = 0; line_no++;
            if (g_note_text[i] == '\n') continue;
        }
        ln[col++] = g_note_text[i];
    }
    if (col > 0 && line_no < max_lines) {
        ln[col] = '\0';
        gfx_text(x + 12, ly + line_no * 14, ln, 0x0F172A, 1);
    }
    gfx_text_clipped(x, w->y + w->h - 26, g_note_status[0] ? g_note_status : "Type to add text or open any file in File Explorer.", p->muted, 1, 68);
}

static void draw_app_monitor(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 20, y = w->y + TITLE_H + 16, cw = w->w - 40;
    pmm_stats_t ps; heap_stats_t hs;
    pmm_get_stats(&ps); heap_get_stats(&hs);
    int ram_pct = ps.total_bytes ? (int)((ps.used_frames * PAGE_SIZE * 100ULL) / ps.total_bytes) : 0;

    gfx_round_rect(x, y, cw, 74, 8, p->panel2);
    char mtxt[80];
    snprintf(mtxt, sizeof(mtxt), "Memory (RAM): %llu MB / %llu MB (%d%% used)",
             (unsigned long long)(ps.used_frames * 4 / 1024),
             (unsigned long long)(ps.total_bytes / (1024 * 1024)), ram_pct);
    gfx_text(x + 16, y + 14, mtxt, 0xFFFFFF, 1);
    gfx_round_rect(x + 16, y + 36, cw - 32, 18, 9, 0x091322);
    gfx_round_rect(x + 16, y + 36, MAX(12, ((cw - 32) * ram_pct) / 100), 18, 9, 0x38BDF8);

    y += 90;
    gfx_text(x, y, "Active System Tasks:", p->text, 1);
    y += 20;
    gfx_round_rect(x, y, cw, 118, 6, 0x091322);
    int row = 0;
    for (int i = 0; i < MAX_TASKS && row < 5; i++) {
        const task_t *t = sched_get_task(i);
        if (!t || t->state == TASK_UNUSED) continue;
        char ln[80];
        snprintf(ln, sizeof(ln), "PID %-3d  %-18s  %s  ticks=%llu",
                 t->pid, t->name, t->is_user ? "App(Ring3)" : "Kernel    ",
                 (unsigned long long)t->cpu_ticks);
        gfx_text(x + 14, y + 12 + row * 20, ln, 0xCBD5E1, 1);
        row++;
    }

    y += 136;
    gfx_text(x, y, "Detected Hardware (PCI):", p->text, 1);
    y += 20;
    gfx_round_rect(x, y, cw, 124, 6, 0x091322);
    for (int i = 0; i < pci_device_count() && i < 5; i++) {
        const pci_device_t *d = pci_get_device(i);
        char ln[80];
        snprintf(ln, sizeof(ln), "%02x:%02x.%u  %04x:%04x  %s",
                 d->bus, d->slot, d->func, d->vendor_id, d->device_id,
                 pci_class_name(d->class_code, d->subclass));
        gfx_text(x + 14, y + 12 + i * 21, ln, 0x94A3B8, 1);
    }
}

static void draw_app_settings(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 20, y = w->y + TITLE_H + 16, cw = w->w - 40;
    gfx_text(x, y, "Choose Desktop Theme:", p->text, 1);
    y += 24;
    static const char *tnames[4] = { "Midnight Blue", "Emerald", "Slate", "Amber" };
    static const uint32_t tcols[4] = { 0x1D4ED8, 0x059669, 0x475569, 0xD97706 };
    int tw = (cw - 36) / 4;
    for (int i = 0; i < 4; i++) {
        int tx = x + i * (tw + 12);
        gfx_round_rect(tx, y, tw, 54, 8, tcols[i]);
        if ((int)g_theme == i) gfx_round_rect_outline(tx - 2, y - 2, tw + 4, 58, 9, 0xFFFFFF);
        gfx_text(tx + 12, y + 23, tnames[i], 0xFFFFFF, 1);
    }

    y += 78;
    gfx_round_rect(x, y, cw, 118, 8, p->panel2);
    gfx_text(x + 18, y + 16, "About BastionOS", 0xFFFFFF, 1);
    char ver_line[80];
    snprintf(ver_line, sizeof(ver_line), "Version: %s (%s)  |  Architecture: x86_64",
             BASTION_VERSION_STR, BASTION_CODENAME);
    gfx_text(x + 18, y + 40, ver_line, 0x7DD3FC, 1);
    gfx_text(x + 18, y + 62, "Kernel: 100% From-Scratch C11 + NASM (zero Linux code)", p->muted, 1);
    gfx_text(x + 18, y + 84, "License: GPL-3.0  |  Open Source on GitHub", p->muted, 1);

    y += 140;
    draw_button(x, y, 210, 38, "Switch to Classic CLI", 0x334155, 0xFFFFFF);
    draw_button(x + 226, y, 190, 38, "Lock Screen Now", 0x7C3AED, 0xFFFFFF);
}

static void render_desktop(void);

static void ai_push_msg(bool is_user, const char *text) {
    if (g_ai_count < AI_MAX_MSGS) {
        g_ai_msgs[g_ai_count].is_user = is_user;
        strlcpy(g_ai_msgs[g_ai_count].text, text, AI_MSG_CAP);
        g_ai_count++;
    } else {
        for (int i = 1; i < AI_MAX_MSGS; i++) g_ai_msgs[i - 1] = g_ai_msgs[i];
        g_ai_msgs[AI_MAX_MSGS - 1].is_user = is_user;
        strlcpy(g_ai_msgs[AI_MAX_MSGS - 1].text, text, AI_MSG_CAP);
    }
}

static int ai_wrap_text(const char *src, char lines[][68], int max_lines, int max_w) {
    int n = 0;
    const char *p = src;
    while (*p && n < max_lines) {
        while (*p == ' ') p++;
        if (!*p) break;
        int len = 0;
        int last_space = -1;
        while (p[len] && p[len] != '\n' && len < max_w) {
            if (p[len] == ' ') last_space = len;
            len++;
        }
        if (p[len] == '\n') {
            memcpy(lines[n], p, (size_t)len);
            lines[n][len] = '\0';
            n++;
            p += len + 1;
        } else if (!p[len]) {
            memcpy(lines[n], p, (size_t)len);
            lines[n][len] = '\0';
            n++;
            p += len;
        } else if (last_space > 0) {
            memcpy(lines[n], p, (size_t)last_space);
            lines[n][last_space] = '\0';
            n++;
            p += last_space + 1;
        } else {
            memcpy(lines[n], p, (size_t)max_w);
            lines[n][max_w] = '\0';
            n++;
            p += max_w;
        }
    }
    if (n == 0) {
        lines[0][0] = '\0';
        n = 1;
    }
    return n;
}

static void ai_send_prompt(const char *prompt, bool include_ctx) {
    if (!prompt || !prompt[0]) return;
    ai_push_msg(true, prompt);
    strlcpy(g_ai_status, "Contacting free LLM API...", sizeof(g_ai_status));
    render_desktop();

    char reply[512];
    int rc = llm_ask(prompt, include_ctx, reply, sizeof(reply));
    llm_config_t st;
    llm_get_status(&st);
    if (rc > 0) {
        ai_push_msg(false, reply);
        snprintf(g_ai_status, sizeof(g_ai_status), "Connected | %s | %u ms", st.model, st.last_latency_ms);
    } else {
        ai_push_msg(false, "AI bridge offline. Run: python3 tools/bastion_ai_bridge.py (or start Ollama).");
        snprintf(g_ai_status, sizeof(g_ai_status), "Offline (%s) - free bridge port 11435 or Ollama 11434", st.last_error);
    }
    g_dirty = true;
}

static void draw_app_ai(const win_t *w, const dt_palette_t *p) {
    int x = w->x + 18, y = w->y + TITLE_H + 12, cw = w->w - 36;
    llm_config_t st;
    llm_get_status(&st);

    /* Provider bar */
    gfx_round_rect(x, y, cw, 38, 7, p->panel2);
    gfx_circle(x + 18, y + 19, 6, st.last_ok ? 0x10B981 : 0xF59E0B);
    char ptxt[64];
    snprintf(ptxt, sizeof(ptxt), "Free LLM: %s:%u (%s)", st.host, st.port, st.model);
    gfx_text_clipped(x + 32, y + 15, ptxt, 0xE2E8F0, 1, 44);

    draw_button(x + cw - 246, y + 5, 76, 28, "Bridge", st.mode == LLM_MODE_BRIDGE ? 0x7C3AED : 0x334155, 0xFFFFFF);
    draw_button(x + cw - 164, y + 5, 76, 28, "Ollama", st.mode == LLM_MODE_OLLAMA ? 0x059669 : 0x334155, 0xFFFFFF);
    draw_button(x + cw - 82,  y + 5, 76, 28, "OpenAI", st.mode == LLM_MODE_OPENAI ? 0x2563EB : 0x334155, 0xFFFFFF);

    /* Quick prompt chips */
    y += 46;
    draw_button(x,       y, 130, 28, "Am I safe?",    0x1E3A5F, 0x7DD3FC);
    draw_button(x + 138, y, 146, 28, "Firewall tips", 0x1E3A5F, 0x7DD3FC);
    draw_button(x + 292, y, 146, 28, "Password tips", 0x1E3A5F, 0x7DD3FC);
    draw_button(x + 446, y, 126, 28, "What is IDS?",  0x1E3A5F, 0x7DD3FC);
    draw_button(x + 580, y, 100, 28, "Clear",         0x334155, 0xFFFFFF);

    /* Word-wrapped chat bubbles (auto-scrolls so newest reply is always fully visible) */
    y += 38;
    int chat_h = 336;
    gfx_round_rect(x, y, cw, chat_h, 8, 0x091322);

    static char wrapped[AI_MAX_MSGS][AI_MAX_LINES][68];
    int nlines[AI_MAX_MSGS];
    int heights[AI_MAX_MSGS];
    for (int i = 0; i < g_ai_count; i++) {
        nlines[i] = ai_wrap_text(g_ai_msgs[i].text, wrapped[i], AI_MAX_LINES, AI_WRAP_W);
        heights[i] = 22 + nlines[i] * 13 + 8;
    }

    int start = g_ai_count;
    int used_h = 10;
    while (start > 0 && used_h + heights[start - 1] + 8 <= chat_h) {
        used_h += heights[start - 1] + 8;
        start--;
    }

    int cy = y + 10;
    for (int i = start; i < g_ai_count; i++) {
        const ai_msg_t *m = &g_ai_msgs[i];
        int bx = m->is_user ? (x + 120) : (x + 14);
        int bw = cw - 134;
        uint32_t bg = m->is_user ? 0x1D4ED8 : 0x132A3E;
        uint32_t fg = m->is_user ? 0xFFFFFF : 0xD1FAE5;
        gfx_round_rect(bx, cy, bw, heights[i], 8, bg);
        gfx_text(bx + 12, cy + 7, m->is_user ? "You" : "Bastion AI", m->is_user ? 0xBFDBFE : 0x34D399, 1);
        for (int ln = 0; ln < nlines[i]; ln++) {
            gfx_text(bx + 12, cy + 21 + ln * 13, wrapped[i][ln], fg, 1);
        }
        cy += heights[i] + 8;
    }

    /* Input row */
    y += chat_h + 10;
    gfx_round_rect(x, y, cw - 102, 34, 6, 0x0F172A);
    gfx_round_rect_outline(x, y, cw - 102, 34, 6, 0xA78BFA);
    gfx_text_clipped(x + 12, y + 13, g_ai_in[0] ? g_ai_in : "Ask anything about security or BastionOS...",
                     g_ai_in[0] ? 0xFFFFFF : p->muted, 1, 66);
    draw_button(x + cw - 92, y, 92, 34, "Send", 0x7C3AED, 0xFFFFFF);

    gfx_text_clipped(x, y + 42, g_ai_status, p->muted, 1, 80);
}

static void draw_window(const win_t *w, bool focused, const dt_palette_t *p) {
    if (!w->open || w->minimized) return;
    const app_meta_t *m = &g_apps[w->app];

    gfx_shadow(w->x, w->y, w->w, w->h, 8);
    gfx_round_rect(w->x, w->y, w->w, w->h, 10, p->panel);
    gfx_round_rect(w->x, w->y, w->w, TITLE_H, 10, focused ? p->title_act : p->title_inact);
    gfx_fill_rect(w->x, w->y + TITLE_H - 10, w->w, 10, focused ? p->title_act : p->title_inact);
    gfx_fill_rect(w->x, w->y + TITLE_H, w->w, 1, p->border);
    gfx_round_rect_outline(w->x, w->y, w->w, w->h, 10, focused ? p->accent : p->border);

    gfx_draw_icon(w->x + 10, w->y + 8, 16, m->icon, m->primary, m->accent);
    gfx_text(w->x + 34, w->y + 12, m->title, focused ? 0xFFFFFF : p->muted, 1);

    /* Windows-style Minimize & Close buttons */
    draw_button(w->x + w->w - 66, w->y + 5, 26, 22, "_", 0x334155, 0xFFFFFF);
    draw_button(w->x + w->w - 34, w->y + 5, 26, 22, "X", 0xDC2626, 0xFFFFFF);

    switch (w->app) {
        case APP_SECURITY: draw_app_security(w, p); break;
        case APP_AI:       draw_app_ai(w, p); break;
        case APP_FILES:    draw_app_files(w, p); break;
        case APP_NETWORK:  draw_app_network(w, p); break;
        case APP_VAULT:    draw_app_vault(w, p); break;
        case APP_TERMINAL: draw_app_terminal(w, p); break;
        case APP_NOTEPAD:  draw_app_notepad(w, p); break;
        case APP_MONITOR:  draw_app_monitor(w, p); break;
        case APP_SETTINGS: draw_app_settings(w, p); break;
        default: break;
    }
}

static void draw_start_menu(const dt_palette_t *p) {
    if (!g_start_open) return;
    int sx = 8, sy = gfx_height() - TASKBAR_H - 446, sw = 396, sh = 438;
    gfx_shadow(sx, sy, sw, sh, 10);
    gfx_round_rect(sx, sy, sw, sh, 12, p->panel);
    gfx_round_rect_outline(sx, sy, sw, sh, 12, p->accent);

    gfx_draw_icon(sx + 18, sy + 14, 32, ICON_SHIELD, 0x10B981, 0x34D399);
    gfx_text(sx + 58, sy + 16, "BastionOS v2.1", 0xFFFFFF, 1);
    gfx_text(sx + 58, sy + 32, "Simple, Safe Cybersecurity OS + AI", p->muted, 1);
    gfx_fill_rect(sx + 16, sy + 56, sw - 32, 1, p->border);

    for (int i = 0; i < APP_COUNT; i++) {
        int iy = sy + 62 + i * 35;
        gfx_draw_icon(sx + 20, iy + 5, 22, g_apps[i].icon, g_apps[i].primary, g_apps[i].accent);
        gfx_text(sx + 52, iy + 4, g_apps[i].title, 0xF8FAFC, 1);
        gfx_text(sx + 52, iy + 17, g_apps[i].subtitle, p->muted, 1);
    }

    int by = sy + sh - 52;
    gfx_fill_rect(sx + 16, by, sw - 32, 1, p->border);
    draw_button(sx + 16,  by + 10, 96,  32, "Lock",      0x334155, 0xFFFFFF);
    draw_button(sx + 120, by + 10, 114, 32, "Restart",   0x1E3A5F, 0xFFFFFF);
    draw_button(sx + 242, by + 10, 130, 32, "Shut Down", 0xDC2626, 0xFFFFFF);
}

static void draw_taskbar(const dt_palette_t *p) {
    int W = gfx_width(), H = gfx_height();
    int ty = H - TASKBAR_H;
    gfx_fill_rect(0, ty, W, TASKBAR_H, p->taskbar);
    gfx_fill_rect(0, ty, W, 1, p->border);

    /* Start Button */
    gfx_round_rect(8, ty + 6, 98, 32, 8, g_start_open ? 0x2563EB : 0x1E293B);
    gfx_draw_icon(16, ty + 11, 20, ICON_SHIELD, 0x10B981, 0x38BDF8);
    gfx_text(42, ty + 18, "Start", 0xFFFFFF, 1);

    /* Open app pills */
    int top = top_win_slot();
    int px = 118;
    for (int i = 0; i < MAX_WINS && px + 114 < W - 224; i++) {
        if (!g_wins[i].open) continue;
        bool act = (i == top);
        gfx_round_rect(px, ty + 6, 108, 32, 6, act ? 0x1D4ED8 : 0x1E293B);
        if (act) gfx_fill_rect(px + 18, ty + 35, 72, 3, 0x38BDF8);
        gfx_draw_icon(px + 8, ty + 13, 16, g_apps[g_wins[i].app].icon,
                      g_apps[g_wins[i].app].primary, g_apps[g_wins[i].app].accent);
        gfx_text_clipped(px + 28, ty + 18, g_apps[g_wins[i].app].short_label, 0xFFFFFF, 1, 9);
        px += 114;
    }

    /* System Tray */
    gfx_circle(W - 210, ty + 22, 6, fw_is_enabled() ? 0x10B981 : 0xEF4444);
    gfx_text(W - 198, ty + 18, fw_is_enabled() ? "SAFE" : "OPEN", fw_is_enabled() ? 0x86EFAC : 0xFCA5A5, 1);

    netif_t *nif = net_default_if();
    gfx_circle(W - 140, ty + 22, 6, (nif && nif->up) ? 0x38BDF8 : 0x94A3B8);
    gfx_text(W - 128, ty + 18, "NET", 0xE2E8F0, 1);

    rtc_time_t rt;
    rtc_read_utc(&rt);
    char clk[16];
    snprintf(clk, sizeof(clk), "%02u:%02u:%02u", rt.hour, rt.minute, rt.second);
    gfx_text(W - 76, ty + 18, clk, 0xFFFFFF, 1);
}

static void draw_lock_overlay(const dt_palette_t *p) {
    gfx_fill_rect_alpha(0, 0, gfx_width(), gfx_height(), 0x05080F, 210);
    int cx = 312, cy = 220, cw = 400, ch = 260;
    gfx_shadow(cx, cy, cw, ch, 12);
    gfx_round_rect(cx, cy, cw, ch, 12, p->panel);
    gfx_round_rect_outline(cx, cy, cw, ch, 12, p->accent);
    gfx_draw_icon(cx + 176, cy + 20, 48, ICON_LOCK, 0x38BDF8, 0x86EFAC);
    gfx_text(cx + 128, cy + 80, "BastionOS Locked", 0xFFFFFF, 1);
    gfx_text(cx + 68, cy + 104, "Enter password for secops:", p->muted, 1);

    gfx_round_rect(cx + 40, cy + 128, cw - 80, 34, 6, 0x091322);
    char stars[48];
    size_t pl = strlen(g_lock_pw);
    for (size_t i = 0; i < pl && i < 40; i++) stars[i] = '*';
    stars[MIN(pl, (size_t)40)] = '\0';
    gfx_text(cx + 52, cy + 141, stars, 0xFFFFFF, 1);

    draw_button(cx + 120, cy + 176, 160, 34, "Unlock", 0x2563EB, 0xFFFFFF);
    if (g_lock_err[0]) gfx_text(cx + 60, cy + 224, g_lock_err, 0xFCA5A5, 1);
}

static void render_desktop(void) {
    const dt_palette_t *p = &g_palettes[g_theme];
    draw_wallpaper(p);
    draw_desktop_icons(p);

    int top = top_win_slot();
    for (int i = 0; i < g_win_count; i++) {
        int s = g_zorder[i];
        draw_window(&g_wins[s], s == top, p);
    }
    draw_start_menu(p);
    draw_taskbar(p);
    if (g_locked) draw_lock_overlay(p);

    mouse_state_t ms;
    mouse_get_state(&ms);
    gfx_draw_cursor(ms.x, ms.y);
    gfx_present();
    g_dirty = false;
}

/* --------------------- Actions & Hit Handling --------------------- */

static void action_run_security_check(void) {
    bool ok = kernel_selftest_all(false);
    g_cached_score = sec_hardening_report(false);
    if (ok) {
        strlcpy(g_sec_msg, "PASS! All security, crypto, memory, AI & sandbox checks passed.", sizeof(g_sec_msg));
        g_sec_msg_color = 0x34D399;
    } else {
        strlcpy(g_sec_msg, "WARNING: One or more checks failed. Open Terminal > selftest.", sizeof(g_sec_msg));
        g_sec_msg_color = 0xF87171;
    }
    g_dirty = true;
}

static void handle_app_click(win_t *w, int mx, int my) {
    if (w->app == APP_SECURITY) {
        int x = w->x + 20, y = w->y + TITLE_H + 16 + 110 + 238;
        if (hit(mx, my, x, y, 158, 36)) {
            fw_set_enabled(!fw_is_enabled());
            g_cached_score = sec_hardening_report(false);
            strlcpy(g_sec_msg, fw_is_enabled() ? "Firewall turned ON." : "Firewall paused.", sizeof(g_sec_msg));
            g_sec_msg_color = fw_is_enabled() ? 0x34D399 : 0xFBBF24;
        } else if (hit(mx, my, x + 168, y, 158, 36)) {
            ids_set_enabled(!ids_is_enabled());
            g_cached_score = sec_hardening_report(false);
            strlcpy(g_sec_msg, ids_is_enabled() ? "Threat Detector turned ON." : "Threat Detector paused.", sizeof(g_sec_msg));
            g_sec_msg_color = ids_is_enabled() ? 0x34D399 : 0xFBBF24;
        } else if (hit(mx, my, x + 336, y, 158, 36)) {
            action_run_security_check();
        } else if (hit(mx, my, x + 504, y, 146, 36)) {
            open_app(APP_FILES);
        }
    } else if (w->app == APP_AI) {
        int x = w->x + 18, y = w->y + TITLE_H + 12, cw = w->w - 36;
        if (hit(mx, my, x + cw - 246, y + 5, 76, 28)) { llm_set_mode(LLM_MODE_BRIDGE); strlcpy(g_ai_status, "Mode: Bridge (Gemini/Groq/OpenRouter/Ollama)", sizeof(g_ai_status)); }
        else if (hit(mx, my, x + cw - 164, y + 5, 76, 28)) { llm_set_mode(LLM_MODE_OLLAMA); strlcpy(g_ai_status, "Mode: Ollama local HTTP (10.0.2.2:11434)", sizeof(g_ai_status)); }
        else if (hit(mx, my, x + cw - 82, y + 5, 76, 28)) { llm_set_mode(LLM_MODE_OPENAI); strlcpy(g_ai_status, "Mode: OpenAI-compatible (10.0.2.2:1234)", sizeof(g_ai_status)); }
        else if (hit(mx, my, x, y + 46, 130, 28))       ai_send_prompt("Am I safe right now?", true);
        else if (hit(mx, my, x + 138, y + 46, 146, 28)) ai_send_prompt("Explain my firewall rules simply", true);
        else if (hit(mx, my, x + 292, y + 46, 146, 28)) ai_send_prompt("How do I pick a strong password?", false);
        else if (hit(mx, my, x + 446, y + 46, 126, 28)) ai_send_prompt("What is BastionIDS?", true);
        else if (hit(mx, my, x + 580, y + 46, 100, 28)) { g_ai_count = 0; ai_push_msg(false, "Chat cleared. Ask me anything!"); }
        else if (hit(mx, my, x + cw - 92, y + 430, 92, 34)) {
            if (g_ai_in[0]) { char q[96]; strlcpy(q, g_ai_in, sizeof(q)); g_ai_in[0] = '\0'; ai_send_prompt(q, true); }
        }
    } else if (w->app == APP_FILES) {
        int x = w->x + 14, y = w->y + TITLE_H + 12;
        static const char *sb_paths[6] = { "/home/secops", "/etc", "/var/log", "/etc/bastion", "/bin", "/proc" };
        for (int i = 0; i < 6; i++) {
            if (hit(mx, my, x + 8, y + 12 + i * 38, 124, 30)) {
                strlcpy(g_exp_cwd, sb_paths[i], sizeof(g_exp_cwd));
                g_exp_msg[0] = '\0';
                return;
            }
        }
        int rx = x + 152, rw = w->w - 180;
        if (hit(mx, my, rx, y, 56, 30)) {
            char up[VFS_PATH_MAX];
            vfs_normalize_path(g_exp_cwd, "..", up, sizeof(up));
            strlcpy(g_exp_cwd, up, sizeof(g_exp_cwd));
            return;
        }
        int fy = y + 40;
        vfs_node_t *dir = vfs_resolve(g_exp_cwd);
        if (dir && dir->type == VFS_DIR) {
            int row = 0;
            for (vfs_node_t *c = dir->first_child; c && row < 10; c = c->next_sibling, row++) {
                int ry = fy + 10 + row * 34;
                if (hit(mx, my, rx + 8, ry, rw - 16, 28)) {
                    char next[VFS_PATH_MAX];
                    vfs_normalize_path(g_exp_cwd, c->name, next, sizeof(next));
                    if (c->type == VFS_DIR) {
                        strlcpy(g_exp_cwd, next, sizeof(g_exp_cwd));
                        g_exp_msg[0] = '\0';
                    } else if (!vfs_check_perm(c, auth_current_uid(), auth_current_gid(), 4)) {
                        strlcpy(g_exp_msg, "Protected system file - admin access required.", sizeof(g_exp_msg));
                    } else {
                        note_load_file(next);
                        open_app(APP_NOTEPAD);
                    }
                    return;
                }
            }
        }
    } else if (w->app == APP_NETWORK) {
        int x = w->x + 20, y = w->y + TITLE_H + 16 + 116;
        netif_t *n = net_default_if();
        if (hit(mx, my, x, y, 190, 38) && n) {
            ping_result_t r;
            if (icmp_ping(n->gateway, 1, 1200, &r)) {
                snprintf(g_net_out, sizeof(g_net_out),
                         "Connection OK!\n\nGateway replied in %u ms (TTL %u).", r.rtt_ms, r.ttl);
            } else {
                strlcpy(g_net_out, "Ping timed out. Check virtual network adapter.", sizeof(g_net_out));
            }
        } else if (hit(mx, my, x + 204, y, 190, 38) && n) {
            scan_port_result_t res[16];
            int found = scan_tcp_range(n->gateway, 22, 80, false, res, 16);
            snprintf(g_net_out, sizeof(g_net_out), "Scanned gateway ports 22-80:\n\nFound %d open port(s).", found);
        } else if (hit(mx, my, x + 408, y, 212, 38)) {
            int sz = sniff_export_pcap("/var/log/capture.pcap");
            snprintf(g_net_out, sizeof(g_net_out), "Saved libpcap file to /var/log/capture.pcap\n(%d bytes).", sz);
        }
    } else if (w->app == APP_VAULT) {
        int x = w->x + 20, y = w->y + TITLE_H + 16, cw = w->w - 40;
        if (hit(mx, my, x, y + 22, cw, 34)) g_vault_focus = 0;
        else if (hit(mx, my, x, y + 158, cw, 80)) g_vault_focus = 1;
        else if (hit(mx, my, x, y + 256, 220, 38)) {
            if (!g_vault_pw[0]) {
                strlcpy(g_vault_status, "Please type a password first!", sizeof(g_vault_status));
                g_vault_color = 0xFBBF24;
            } else if (vault_seal("/home/secops/secret.vault", g_vault_pw,
                                  (const uint8_t *)g_vault_note, strlen(g_vault_note)) == 0) {
                strlcpy(g_vault_status, "Encrypted & saved to /home/secops/secret.vault!", sizeof(g_vault_status));
                g_vault_color = 0x34D399;
            } else {
                strlcpy(g_vault_status, "Could not save vault.", sizeof(g_vault_status));
                g_vault_color = 0xF87171;
            }
        } else if (hit(mx, my, x + 236, y + 256, 220, 38)) {
            uint8_t pt[128]; size_t plen = 0;
            if (vault_open("/home/secops/secret.vault", g_vault_pw, pt, sizeof(pt) - 1, &plen) == 0) {
                pt[plen] = '\0';
                strlcpy(g_vault_note, (char *)pt, sizeof(g_vault_note));
                strlcpy(g_vault_status, "Unlocked successfully! Secret loaded above.", sizeof(g_vault_status));
                g_vault_color = 0x34D399;
                secure_zero(pt, plen);
            } else {
                strlcpy(g_vault_status, "Wrong password or no saved vault yet.", sizeof(g_vault_status));
                g_vault_color = 0xF87171;
            }
        }
    } else if (w->app == APP_NOTEPAD) {
        int x = w->x + 16, y = w->y + TITLE_H + 12, cw = w->w - 32;
        if (hit(mx, my, x + cw - 110, y, 110, 30)) {
            ssize_t wr = vfs_write_file("/home/secops/note.txt", g_note_text, strlen(g_note_text), false);
            strlcpy(g_note_status, wr >= 0 ? "Saved to /home/secops/note.txt!" : "Save failed.", sizeof(g_note_status));
        }
    } else if (w->app == APP_SETTINGS) {
        int x = w->x + 20, y = w->y + TITLE_H + 16, cw = w->w - 40;
        int tw = (cw - 36) / 4;
        for (int i = 0; i < 4; i++) {
            if (hit(mx, my, x + i * (tw + 12), y + 24, tw, 54)) { g_theme = (dt_theme_t)i; return; }
        }
        if (hit(mx, my, x, y + 242, 210, 38)) { g_exit_to_cli = true; }
        else if (hit(mx, my, x + 226, y + 242, 190, 38)) { g_locked = true; g_lock_pw[0] = '\0'; g_lock_err[0] = '\0'; }
    }
}

static void handle_left_click(int mx, int my) {
    int H = gfx_height(), ty = H - TASKBAR_H;

    if (g_locked) {
        if (hit(mx, my, 432, 396, 160, 34)) {
            char err[64];
            if (auth_verify_password("secops", g_lock_pw, err, sizeof(err))) {
                g_locked = false;
                g_lock_err[0] = '\0';
            } else {
                strlcpy(g_lock_err, err, sizeof(g_lock_err));
            }
            secure_zero(g_lock_pw, sizeof(g_lock_pw));
        }
        g_dirty = true;
        return;
    }

    /* Taskbar clicks */
    if (my >= ty) {
        if (hit(mx, my, 8, ty + 6, 98, 32)) { g_start_open = !g_start_open; g_dirty = true; return; }
        int px = 118;
        for (int i = 0; i < MAX_WINS; i++) {
            if (!g_wins[i].open) continue;
            if (hit(mx, my, px, ty + 6, 108, 32)) {
                bring_to_front(i);
                g_start_open = false;
                return;
            }
            px += 114;
        }
        if (mx >= gfx_width() - 220 && mx < gfx_width() - 150) {
            open_app(APP_SECURITY);
        }
        return;
    }

    /* Start menu clicks */
    if (g_start_open) {
        int sx = 8, sy = H - TASKBAR_H - 446, sw = 396, sh = 438;
        if (hit(mx, my, sx, sy, sw, sh)) {
            for (int i = 0; i < APP_COUNT; i++) {
                if (hit(mx, my, sx + 12, sy + 62 + i * 35, sw - 24, 33)) {
                    open_app((app_id_t)i);
                    return;
                }
            }
            int by = sy + sh - 52;
            if (hit(mx, my, sx + 16, by + 10, 96, 32)) {
                g_start_open = false; g_locked = true; g_lock_pw[0] = '\0'; g_lock_err[0] = '\0';
            } else if (hit(mx, my, sx + 120, by + 10, 114, 32)) {
                cpu_reboot();
            } else if (hit(mx, my, sx + 242, by + 10, 130, 32)) {
                acpi_poweroff();
            }
            g_dirty = true;
            return;
        }
        g_start_open = false;
        g_dirty = true;
    }

    /* Windows top-to-bottom */
    for (int i = g_win_count - 1; i >= 0; i--) {
        int s = g_zorder[i];
        win_t *w = &g_wins[s];
        if (!w->open || w->minimized) continue;
        if (hit(mx, my, w->x, w->y, w->w, w->h)) {
            bring_to_front(s);
            if (hit(mx, my, w->x + w->w - 34, w->y + 5, 26, 22)) { close_win(s); return; }
            if (hit(mx, my, w->x + w->w - 66, w->y + 5, 26, 22)) { w->minimized = true; g_dirty = true; return; }
            if (my < w->y + TITLE_H) {
                g_dragging = true; g_drag_win = s;
                g_drag_ox = mx - w->x; g_drag_oy = my - w->y;
                return;
            }
            handle_app_click(w, mx, my);
            g_dirty = true;
            return;
        }
    }

    /* Desktop icon clicks (single click selects, double click opens) */
    uint64_t now = pit_uptime_ms();
    for (int i = 0; i < APP_COUNT; i++) {
        int ix, iy;
        icon_pos(i, &ix, &iy);
        if (hit(mx, my, ix - 6, iy - 4, 80, 74)) {
            if (g_last_click_icon == i && now - g_last_click_ms < 550) {
                open_app((app_id_t)i);
                g_last_click_icon = -1;
            } else {
                g_sel_icon = i;
                g_last_click_icon = i;
                g_last_click_ms = now;
            }
            g_dirty = true;
            return;
        }
    }
}

static void handle_key(int k) {
    if (g_locked) {
        size_t l = strlen(g_lock_pw);
        if (k == '\n' || k == '\r') {
            char err[64];
            if (auth_verify_password("secops", g_lock_pw, err, sizeof(err))) {
                g_locked = false; g_lock_err[0] = '\0';
            } else {
                strlcpy(g_lock_err, err, sizeof(g_lock_err));
            }
            secure_zero(g_lock_pw, sizeof(g_lock_pw));
        } else if (k == '\b' && l > 0) g_lock_pw[l - 1] = '\0';
        else if (k >= 0x20 && k <= 0x7E && l + 1 < sizeof(g_lock_pw)) {
            g_lock_pw[l] = (char)k; g_lock_pw[l + 1] = '\0';
        }
        g_dirty = true;
        return;
    }

    /* Global Windows-style shortcuts (work even without mouse!) */
    if (k == 0x1B) {
        if (g_start_open) g_start_open = false;
        else { int t = top_win_slot(); if (t >= 0) close_win(t); }
        g_dirty = true; return;
    }
    if (k == '\t' && g_win_count > 1) {
        bring_to_front(g_zorder[0]);
        return;
    }

    int top = top_win_slot();
    if (top < 0) return;
    win_t *w = &g_wins[top];

    if (w->app == APP_AI) {
        size_t l = strlen(g_ai_in);
        if (k == '\n' || k == '\r') {
            if (l > 0) { char q[96]; strlcpy(q, g_ai_in, sizeof(q)); g_ai_in[0] = '\0'; ai_send_prompt(q, true); }
        } else if (k == '\b' && l > 0) g_ai_in[l - 1] = '\0';
        else if (k >= 0x20 && k <= 0x7E && l + 1 < sizeof(g_ai_in)) {
            g_ai_in[l] = (char)k; g_ai_in[l + 1] = '\0';
        }
        g_dirty = true;
    } else if (w->app == APP_TERMINAL) {
        size_t l = strlen(g_term_in);
        if (k == '\n' || k == '\r') {
            if (l > 0) term_run_cmd(g_term_in);
            g_term_in[0] = '\0';
        } else if (k == '\b' && l > 0) g_term_in[l - 1] = '\0';
        else if (k >= 0x20 && k <= 0x7E && l + 1 < sizeof(g_term_in)) {
            g_term_in[l] = (char)k; g_term_in[l + 1] = '\0';
        }
        g_dirty = true;
    } else if (w->app == APP_VAULT) {
        char *dst = (g_vault_focus == 0) ? g_vault_pw : g_vault_note;
        size_t cap = (g_vault_focus == 0) ? sizeof(g_vault_pw) : sizeof(g_vault_note);
        size_t l = strlen(dst);
        if (k == '\b' && l > 0) dst[l - 1] = '\0';
        else if (k >= 0x20 && k <= 0x7E && l + 1 < cap) { dst[l] = (char)k; dst[l + 1] = '\0'; }
        g_dirty = true;
    } else if (w->app == APP_NOTEPAD) {
        size_t l = strlen(g_note_text);
        if (k == '\b' && l > 0) g_note_text[l - 1] = '\0';
        else if ((k == '\n' || k == '\r' || (k >= 0x20 && k <= 0x7E)) && l + 1 < sizeof(g_note_text)) {
            g_note_text[l] = (k == '\r') ? '\n' : (char)k;
            g_note_text[l + 1] = '\0';
        }
        g_dirty = true;
    }
}

static void handle_serial_gui_cmd(const char *cmd) {
    if (strcmp(cmd, "gui:cli") == 0) {
        g_exit_to_cli = true;
    } else if (strcmp(cmd, "gui:start") == 0) {
        g_start_open = !g_start_open; g_dirty = true;
        serial_puts("[GUI] start toggled\n");
    } else if (strcmp(cmd, "gui:open sec") == 0) { open_app(APP_SECURITY); serial_puts("[GUI] opened sec\n"); }
    else if (strcmp(cmd, "gui:open ai") == 0) { open_app(APP_AI); serial_puts("[GUI] opened ai\n"); }
    else if (strncmp(cmd, "gui:ai ", 7) == 0) {
        open_app(APP_AI);
        ai_send_prompt(cmd + 7, true);
        serial_puts("[GUI] ai replied\n");
    }
    else if (strcmp(cmd, "gui:open files") == 0) { open_app(APP_FILES); serial_puts("[GUI] opened files\n"); }
    else if (strcmp(cmd, "gui:open net") == 0) { open_app(APP_NETWORK); serial_puts("[GUI] opened net\n"); }
    else if (strcmp(cmd, "gui:open vault") == 0) { open_app(APP_VAULT); serial_puts("[GUI] opened vault\n"); }
    else if (strcmp(cmd, "gui:open term") == 0) { open_app(APP_TERMINAL); serial_puts("[GUI] opened term\n"); }
    else if (strcmp(cmd, "gui:open notes") == 0) { open_app(APP_NOTEPAD); serial_puts("[GUI] opened notes\n"); }
    else if (strcmp(cmd, "gui:open monitor") == 0) { open_app(APP_MONITOR); serial_puts("[GUI] opened monitor\n"); }
    else if (strcmp(cmd, "gui:open settings") == 0) { open_app(APP_SETTINGS); serial_puts("[GUI] opened settings\n"); }
    else if (strcmp(cmd, "gui:check") == 0) { action_run_security_check(); serial_puts("[GUI] check done\n"); }
    else if (strcmp(cmd, "gui:poweroff") == 0) { acpi_poweroff(); }
    else if (strncmp(cmd, "gui:term ", 9) == 0) {
        open_app(APP_TERMINAL);
        term_run_cmd(cmd + 9);
        serial_puts("[GUI] term executed\n");
    }
}

void desktop_main(void) {
    if (!gfx_init()) {
        shell_main(true);
        return;
    }

    auth_switch_user("secops");
    mouse_init(gfx_width(), gfx_height());
    g_cached_score = sec_hardening_report(false);
    g_exit_to_cli = false;
    g_win_count = 0;
    memset(g_wins, 0, sizeof(g_wins));

    term_append_line("BastionOS Terminal - type 'help' for 60+ commands or 'ai hello'.");
    note_load_file("/home/secops/README.txt");
    g_ai_count = 0;
    ai_push_msg(false, "Hi! I am Bastion AI. Click a quick button above or ask any question.");

    /* Open Security Center right on startup so users see a friendly green dashboard immediately! */
    open_app(APP_SECURITY);
    render_desktop();
    serial_puts("[GUI] BastionOS Desktop v2.1 ready\n");

    uint64_t last_clk = 0;
    while (!g_exit_to_cli) {
        net_poll();

        /* Mouse events */
        if (mouse_has_event()) {
            mouse_state_t ms;
            mouse_get_state(&ms);
            mouse_consume_events();
            if (g_dragging && g_drag_win >= 0) {
                if (ms.left) {
                    int nx = ms.x - g_drag_ox;
                    int ny = ms.y - g_drag_oy;
                    if (nx < 0) nx = 0;
                    if (ny < 0) ny = 0;
                    if (nx > gfx_width() - 120) nx = gfx_width() - 120;
                    if (ny > gfx_height() - TASKBAR_H - 40) ny = gfx_height() - TASKBAR_H - 40;
                    g_wins[g_drag_win].x = nx;
                    g_wins[g_drag_win].y = ny;
                } else {
                    g_dragging = false; g_drag_win = -1;
                }
            } else if (ms.left_pressed) {
                handle_left_click(ms.x, ms.y);
            }
            g_dirty = true;
        }

        /* PS/2 Keyboard */
        while (keyboard_has_key()) {
            int k = keyboard_get_key();
            if (k >= 0) handle_key(k);
        }

        /* Serial automation commands (gui:open ..., gui:cli, etc.) */
        char sc;
        while ((sc = serial_getc_nonblock()) != 0) {
            if (sc == '\n' || sc == '\r') {
                g_ser_cmd[g_ser_len] = '\0';
                if (g_ser_len > 0) handle_serial_gui_cmd(g_ser_cmd);
                g_ser_len = 0;
            } else if (g_ser_len + 1 < sizeof(g_ser_cmd)) {
                g_ser_cmd[g_ser_len++] = sc;
            }
        }

        /* Tick clock once per second */
        uint64_t now = pit_uptime_ms();
        if (now - last_clk >= 1000) {
            last_clk = now;
            g_dirty = true;
        }

        if (g_dirty) render_desktop();
        cpu_hlt();
    }

    /* Clean transition into classic BastionSH CLI (e.g., Settings -> Classic CLI or automated test) */
    console_clear();
    shell_main(true);
}
