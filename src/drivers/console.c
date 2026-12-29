#include <bastion/drivers.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/sec.h>
#include <bastion/net.h>
#include <bastion/string.h>

static console_theme_t g_theme = THEME_CYBER_DARK;
static uint32_t g_bg = 0x0A0E14;
static uint32_t g_fg = 0xD8DEE9;
static uint8_t  g_vga_attr = 0x0F;
static uint32_t g_cur_fg = 0xD8DEE9;
static uint32_t g_cur_bg = 0x0A0E14;

static int g_row = 0;
static int g_col = 0;
static int g_rows = 24;
static int g_cols = 80;
static bool g_echo = true;

/* Output capture hook for shell redirection (>, >>) */
static char   *g_cap_buf = NULL;
static size_t  g_cap_cap = 0;
static size_t *g_cap_len = NULL;

/* ANSI escape parser state */
static int  g_ansi_state = 0; /* 0=normal, 1=ESC, 2=CSI */
static char g_ansi_buf[24];
static int  g_ansi_len = 0;

/* Input ring buffer (shared by PS/2 keyboard & serial) */
#define CON_IN_BUF 256
static volatile int g_in_buf[CON_IN_BUF];
static volatile uint32_t g_in_head = 0;
static volatile uint32_t g_in_tail = 0;

static const uint32_t ansi_palette[16] = {
    0x0A0E14, /* 0 black */
    0xFF5555, /* 1 red */
    0x50FA7B, /* 2 green */
    0xF1FA8C, /* 3 yellow */
    0x61AFEF, /* 4 blue */
    0xBD93F9, /* 5 magenta */
    0x00F5D4, /* 6 cyan */
    0xE5E9F0, /* 7 white */
    0x4C566A, /* 8 bright black */
    0xFF6E6E, /* 9 bright red */
    0x69FF94, /* 10 bright green */
    0xFFFFA5, /* 11 bright yellow */
    0x7AA2F7, /* 12 bright blue */
    0xFF92DF, /* 13 bright magenta */
    0x8BE9FD, /* 14 bright cyan */
    0xFFFFFF  /* 15 bright white */
};

static const uint8_t ansi_to_vga[8] = { 0, 4, 2, 6, 1, 5, 3, 7 };

void console_set_theme(console_theme_t theme) {
    g_theme = theme;
    switch (theme) {
        case THEME_MATRIX: g_bg = 0x020802; g_fg = 0x39FF14; break;
        case THEME_AMBER:  g_bg = 0x0E0900; g_fg = 0xFFB000; break;
        case THEME_OCEAN:  g_bg = 0x061428; g_fg = 0xCCF2F4; break;
        default:           g_bg = 0x0A0E14; g_fg = 0xD8DEE9; break;
    }
    g_cur_fg = g_fg;
    g_cur_bg = g_bg;
    fb_set_theme(theme);
}

console_theme_t console_get_theme(void) { return g_theme; }

void console_init(const mb2_tag_fb_t *fb_tag, bool no_fb) {
    console_set_theme(THEME_CYBER_DARK);
    if (!no_fb && fb_tag && fb_init(fb_tag)) {
        g_cols = fb_cols();
        g_rows = fb_rows();
    } else {
        vga_init();
        g_cols = 80;
        g_rows = 24;
    }
    g_row = 0;
    g_col = 0;
    console_update_status();
}

void console_set_color(uint8_t fg_ansi, uint8_t bg_ansi) {
    if (fg_ansi < 16) g_cur_fg = ansi_palette[fg_ansi];
    if (bg_ansi < 16) g_cur_bg = ansi_palette[bg_ansi];
    uint8_t vfg = ansi_to_vga[fg_ansi & 7];
    uint8_t vbg = ansi_to_vga[bg_ansi & 7];
    if (fg_ansi >= 8) vfg |= 8;
    g_vga_attr = (uint8_t)((vbg << 4) | vfg);
}

void console_reset_color(void) {
    g_cur_fg = g_fg;
    g_cur_bg = g_bg;
    g_vga_attr = 0x0F;
}

static void apply_ansi_sgr(const char *params) {
    if (!*params) {
        console_reset_color();
        return;
    }
    int val = 0;
    const char *p = params;
    for (;;) {
        if (isdigit((uint8_t)*p)) {
            val = val * 10 + (*p - '0');
        } else {
            if (val == 0) console_reset_color();
            else if (val == 1) {
                /* Bold -> brighten if currently normal */
                for (int i = 0; i < 8; i++) {
                    if (g_cur_fg == ansi_palette[i]) {
                        g_cur_fg = ansi_palette[i + 8];
                        g_vga_attr |= 0x08;
                        break;
                    }
                }
            } else if (val >= 30 && val <= 37) {
                int idx = val - 30;
                g_cur_fg = ansi_palette[idx];
                g_vga_attr = (uint8_t)((g_vga_attr & 0xF0) | ansi_to_vga[idx]);
            } else if (val >= 90 && val <= 97) {
                int idx = val - 90;
                g_cur_fg = ansi_palette[idx + 8];
                g_vga_attr = (uint8_t)((g_vga_attr & 0xF0) | ansi_to_vga[idx] | 0x08);
            } else if (val >= 40 && val <= 47) {
                int idx = val - 40;
                g_cur_bg = ansi_palette[idx];
                g_vga_attr = (uint8_t)((g_vga_attr & 0x0F) | (ansi_to_vga[idx] << 4));
            } else if (val == 39) {
                g_cur_fg = g_fg;
            } else if (val == 49) {
                g_cur_bg = g_bg;
            }
            val = 0;
            if (*p == '\0') break;
        }
        p++;
    }
}

extern void fb_erase_cursor_underline(int col, int row, uint32_t bg);

static void erase_cursor_cell(void) {
    /* Only erase the 2px cursor underline so \r\n never wipes column 0's character! */
    if (fb_is_active()) {
        fb_erase_cursor_underline(g_col, g_row, g_cur_bg);
    }
}

void console_clear(void) {
    if (fb_is_active()) {
        fb_clear(g_bg);
    } else {
        vga_clear();
    }
    g_row = 0;
    g_col = 0;
    console_update_status();
}

static void console_putc_raw(char c) {
    /* Capture mode for shell output redirection */
    if (g_cap_buf && g_cap_len) {
        if (*g_cap_len + 1 < g_cap_cap) {
            g_cap_buf[(*g_cap_len)++] = c;
            g_cap_buf[*g_cap_len] = '\0';
        }
        return;
    }

    /* Always mirror to COM1 serial */
    serial_putc(c);

    /* Minimal ANSI CSI parser so colors look great everywhere and don't clutter FB/VGA */
    if (g_ansi_state == 1) {
        if (c == '[') {
            g_ansi_state = 2;
            g_ansi_len = 0;
            return;
        }
        g_ansi_state = 0;
    } else if (g_ansi_state == 2) {
        if (c == 'm') {
            g_ansi_buf[g_ansi_len] = '\0';
            apply_ansi_sgr(g_ansi_buf);
            g_ansi_state = 0;
            return;
        } else if (c == 'J' || c == 'H' || c == 'K') {
            if (c == 'J' && g_ansi_buf[0] == '2') console_clear();
            g_ansi_state = 0;
            return;
        } else if (g_ansi_len < (int)sizeof(g_ansi_buf) - 1) {
            g_ansi_buf[g_ansi_len++] = c;
            return;
        } else {
            g_ansi_state = 0;
            return;
        }
    } else if ((uint8_t)c == 0x1B) {
        g_ansi_state = 1;
        return;
    }

    if (fb_is_active()) {
        erase_cursor_cell();
        if (c == '\r') {
            g_col = 0;
        } else if (c == '\n') {
            g_col = 0;
            g_row++;
        } else if (c == '\b') {
            if (g_col > 0) {
                g_col--;
                fb_draw_char(g_col, g_row, ' ', g_cur_fg, g_cur_bg);
            }
        } else if (c == '\t') {
            int next = (g_col + 4) & ~3;
            while (g_col < next && g_col < g_cols) {
                fb_draw_char(g_col++, g_row, ' ', g_cur_fg, g_cur_bg);
            }
        } else if ((uint8_t)c >= 0x20 && (uint8_t)c <= 0x7E) {
            fb_draw_char(g_col++, g_row, c, g_cur_fg, g_cur_bg);
        }
        if (g_col >= g_cols) {
            g_col = 0;
            g_row++;
        }
        if (g_row >= g_rows) {
            fb_scroll_up(g_bg);
            g_row = g_rows - 1;
        }
        fb_draw_cursor(g_col, g_row, g_theme == THEME_AMBER ? 0xFFB000 : 0x00F5D4);
    } else {
        vga_putc(c, g_vga_attr);
    }
}

void console_putc(char c) {
    console_putc_raw(c);
}

void console_puts(const char *s) {
    if (!s) return;
    while (*s) console_putc_raw(*s++);
}

void console_write(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) console_putc_raw(s[i]);
}

void console_set_output_capture(char *buf, size_t cap, size_t *len_out) {
    g_cap_buf = buf;
    g_cap_cap = cap;
    g_cap_len = len_out;
    if (buf && cap > 0 && len_out) {
        *len_out = 0;
        buf[0] = '\0';
    }
}

void console_set_echo(bool enabled) { g_echo = enabled; }

void console_update_status(void) {
    pmm_stats_t ps;
    pmm_get_stats(&ps);
    netif_t *nif = net_default_if();
    char ipbuf[20] = "down";
    if (nif && nif->up) ip_format(nif->ip, ipbuf, sizeof(ipbuf));

    const user_account_t *u = auth_current_user();
    const char *uname = u ? u->username : "login";
    uint64_t up_s = pit_uptime_ms() / 1000ULL;

    char left[80];
    char right[80];
    snprintf(left, sizeof(left), " BASTION OS v%s | %s | IP:%s | FW:%s | IDS:%s(%d)",
             BASTION_VERSION_STR, uname, ipbuf,
             fw_is_enabled() ? "ON" : "OFF",
             ids_is_enabled() ? "ON" : "OFF",
             ids_alert_count());
    snprintf(right, sizeof(right), "RAM:%llu/%lluMB  UP:%llus ",
             (unsigned long long)(ps.used_frames * 4 / 1024),
             (unsigned long long)(ps.total_bytes / (1024 * 1024)),
             (unsigned long long)up_s);

    if (fb_is_active()) {
        fb_draw_status_bar(left, right);
    } else {
        char bar[81];
        snprintf(bar, sizeof(bar), "%-56s %22s", left, right);
        vga_write_at(0, 0, bar, 0x30);
    }
}

void console_push_char(char c) {
    uint32_t next = (g_in_head + 1) % CON_IN_BUF;
    if (next != g_in_tail) {
        g_in_buf[g_in_head] = (int)(unsigned char)c;
        g_in_head = next;
    }
}

static int serial_translate_escape(void) {
    char c1 = serial_getc_nonblock();
    if (!c1) {
        pit_sleep_ms(5);
        c1 = serial_getc_nonblock();
    }
    if (c1 == '[' || c1 == 'O') {
        char c2 = serial_getc_nonblock();
        if (!c2) {
            pit_sleep_ms(5);
            c2 = serial_getc_nonblock();
        }
        switch (c2) {
            case 'A': return KEY_UP;
            case 'B': return KEY_DOWN;
            case 'C': return KEY_RIGHT;
            case 'D': return KEY_LEFT;
            case 'H': return KEY_HOME;
            case 'F': return KEY_END;
            case '3': {
                (void)serial_getc_nonblock();
                return KEY_DEL;
            }
            default: return 0;
        }
    }
    return 0x1B;
}

int console_getc_nonblock(void) {
    if (keyboard_has_key()) {
        return keyboard_get_key();
    }
    char sc = serial_getc_nonblock();
    if (sc != 0) {
        if ((uint8_t)sc == 0x1B) return serial_translate_escape();
        if (sc == '\r') return '\n';
        if ((uint8_t)sc == 0x7F) return '\b';
        return (int)(unsigned char)sc;
    }
    if (g_in_head != g_in_tail) {
        int ch = g_in_buf[g_in_tail];
        g_in_tail = (g_in_tail + 1) % CON_IN_BUF;
        return ch;
    }
    return -1;
}

int console_getc(void) {
    uint64_t last_status = 0;
    for (;;) {
        net_poll();
        int k = console_getc_nonblock();
        if (k >= 0) {
            return k;
        }
        uint64_t now = pit_uptime_ms();
        if (now - last_status >= 1000) {
            console_update_status();
            last_status = now;
        }
        cpu_hlt();
    }
}
