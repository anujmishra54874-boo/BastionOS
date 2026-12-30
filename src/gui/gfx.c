#include <bastion/gui.h>
#include <bastion/drivers.h>
#include <bastion/mm.h>
#include <bastion/string.h>

extern const uint8_t *fb_get_glyph(char c);

static uint32_t *g_bb = NULL;
static int g_w = 0;
static int g_h = 0;

bool gfx_init(void) {
    if (!fb_is_active()) return false;
    g_w = (int)fb_width();
    g_h = (int)fb_height();
    size_t bytes = (size_t)g_w * (size_t)g_h * 4;
    g_bb = (uint32_t *)kmalloc(bytes);
    if (!g_bb) return false;
    memset(g_bb, 0, bytes);
    return true;
}

int gfx_width(void)  { return g_w; }
int gfx_height(void) { return g_h; }

void gfx_clear(uint32_t color) {
    if (!g_bb) return;
    uint64_t pair = ((uint64_t)color << 32) | (uint64_t)color;
    uint64_t *p = (uint64_t *)g_bb;
    size_t n = ((size_t)g_w * (size_t)g_h) / 2;
    for (size_t i = 0; i < n; i++) p[i] = pair;
}

void gfx_pixel(int x, int y, uint32_t color) {
    if ((unsigned)x >= (unsigned)g_w || (unsigned)y >= (unsigned)g_h) return;
    g_bb[y * g_w + x] = color;
}

static inline uint32_t blend_rgb(uint32_t dst, uint32_t src, uint8_t a) {
    uint32_t inv = 255U - (uint32_t)a;
    uint32_t r = ((((src >> 16) & 0xFF) * a) + (((dst >> 16) & 0xFF) * inv)) >> 8;
    uint32_t g = ((((src >> 8) & 0xFF) * a) + (((dst >> 8) & 0xFF) * inv)) >> 8;
    uint32_t b = (((src & 0xFF) * a) + ((dst & 0xFF) * inv)) >> 8;
    return (r << 16) | (g << 8) | b;
}

void gfx_blend_pixel(int x, int y, uint32_t color, uint8_t alpha) {
    if ((unsigned)x >= (unsigned)g_w || (unsigned)y >= (unsigned)g_h) return;
    uint32_t *p = &g_bb[y * g_w + x];
    *p = blend_rgb(*p, color, alpha);
}

void gfx_fill_rect(int x, int y, int w, int h, uint32_t color) {
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > g_w) w = g_w - x;
    if (y + h > g_h) h = g_h - y;
    if (w <= 0 || h <= 0) return;
    for (int row = y; row < y + h; row++) {
        uint32_t *dst = g_bb + row * g_w + x;
        for (int col = 0; col < w; col++) dst[col] = color;
    }
}

void gfx_fill_rect_alpha(int x, int y, int w, int h, uint32_t color, uint8_t alpha) {
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > g_w) w = g_w - x;
    if (y + h > g_h) h = g_h - y;
    if (w <= 0 || h <= 0) return;
    for (int row = y; row < y + h; row++) {
        uint32_t *dst = g_bb + row * g_w + x;
        for (int col = 0; col < w; col++) dst[col] = blend_rgb(dst[col], color, alpha);
    }
}

void gfx_rect_outline(int x, int y, int w, int h, uint32_t color) {
    gfx_fill_rect(x, y, w, 1, color);
    gfx_fill_rect(x, y + h - 1, w, 1, color);
    gfx_fill_rect(x, y, 1, h, color);
    gfx_fill_rect(x + w - 1, y, 1, h, color);
}

void gfx_round_rect(int x, int y, int w, int h, int r, uint32_t color) {
    if (r <= 0) { gfx_fill_rect(x, y, w, h, color); return; }
    if (r > w / 2) r = w / 2;
    if (r > h / 2) r = h / 2;
    gfx_fill_rect(x + r, y, w - 2 * r, h, color);
    gfx_fill_rect(x, y + r, r, h - 2 * r, color);
    gfx_fill_rect(x + w - r, y + r, r, h - 2 * r, color);
    int r2 = r * r;
    for (int dy = 0; dy < r; dy++) {
        for (int dx = 0; dx < r; dx++) {
            int ox = r - dx - 1;
            int oy = r - dy - 1;
            if (ox * ox + oy * oy <= r2) {
                gfx_pixel(x + dx, y + dy, color);
                gfx_pixel(x + w - 1 - dx, y + dy, color);
                gfx_pixel(x + dx, y + h - 1 - dy, color);
                gfx_pixel(x + w - 1 - dx, y + h - 1 - dy, color);
            }
        }
    }
}

void gfx_round_rect_outline(int x, int y, int w, int h, int r, uint32_t color) {
    gfx_fill_rect(x + r, y, w - 2 * r, 1, color);
    gfx_fill_rect(x + r, y + h - 1, w - 2 * r, 1, color);
    gfx_fill_rect(x, y + r, 1, h - 2 * r, color);
    gfx_fill_rect(x + w - 1, y + r, 1, h - 2 * r, color);
}

void gfx_shadow(int x, int y, int w, int h, int spread) {
    for (int i = spread; i >= 1; i--) {
        uint8_t a = (uint8_t)(16 + (spread - i) * 7);
        gfx_fill_rect_alpha(x + i, y + i + 2, w, h, 0x000000, a);
    }
}

void gfx_gradient_v(int x, int y, int w, int h, uint32_t c_top, uint32_t c_bot) {
    if (h <= 0 || w <= 0) return;
    int r1 = (int)((c_top >> 16) & 0xFF), g1 = (int)((c_top >> 8) & 0xFF), b1 = (int)(c_top & 0xFF);
    int r2 = (int)((c_bot >> 16) & 0xFF), g2 = (int)((c_bot >> 8) & 0xFF), b2 = (int)(c_bot & 0xFF);
    for (int row = 0; row < h; row++) {
        uint32_t r = (uint32_t)(r1 + ((r2 - r1) * row) / h);
        uint32_t g = (uint32_t)(g1 + ((g2 - g1) * row) / h);
        uint32_t b = (uint32_t)(b1 + ((b2 - b1) * row) / h);
        gfx_fill_rect(x, y + row, w, 1, (r << 16) | (g << 8) | b);
    }
}

void gfx_circle(int cx, int cy, int r, uint32_t color) {
    int r2 = r * r;
    for (int dy = -r; dy <= r; dy++) {
        for (int dx = -r; dx <= r; dx++) {
            if (dx * dx + dy * dy <= r2) gfx_pixel(cx + dx, cy + dy, color);
        }
    }
}

void gfx_circle_outline(int cx, int cy, int r, uint32_t color) {
    int r2_out = r * r;
    int r2_in = (r - 2) * (r - 2);
    for (int dy = -r; dy <= r; dy++) {
        for (int dx = -r; dx <= r; dx++) {
            int d2 = dx * dx + dy * dy;
            if (d2 <= r2_out && d2 >= r2_in) gfx_pixel(cx + dx, cy + dy, color);
        }
    }
}

void gfx_char(int x, int y, char c, uint32_t color, int scale) {
    if (scale < 1) scale = 1;
    const uint8_t *g = fb_get_glyph(c);
    for (int gy = 0; gy < 8; gy++) {
        uint8_t bits = g[gy];
        for (int gx = 0; gx < 8; gx++) {
            if (bits & (1U << gx)) {
                if (scale == 1) {
                    gfx_pixel(x + gx, y + gy, color);
                } else {
                    gfx_fill_rect(x + gx * scale, y + gy * scale, scale, scale, color);
                }
            }
        }
    }
}

void gfx_text(int x, int y, const char *s, uint32_t color, int scale) {
    if (!s) return;
    int step = 8 * (scale < 1 ? 1 : scale);
    int cx = x;
    while (*s) {
        if (*s == '\n') { y += step + 4; cx = x; s++; continue; }
        gfx_char(cx, y, *s++, color, scale);
        cx += step;
    }
}

void gfx_text_clipped(int x, int y, const char *s, uint32_t color, int scale, int max_chars) {
    if (!s) return;
    int step = 8 * (scale < 1 ? 1 : scale);
    int cx = x;
    for (int i = 0; s[i] && i < max_chars; i++) {
        gfx_char(cx, y, s[i], color, scale);
        cx += step;
    }
}

void gfx_text_shadow(int x, int y, const char *s, uint32_t color, int scale) {
    gfx_text(x + 1, y + 1, s, 0x05080F, scale);
    gfx_text(x, y, s, color, scale);
}

static void draw_shield_shape(int x, int y, int sz, uint32_t primary, uint32_t accent) {
    int cx = x + sz / 2;
    for (int row = 0; row < sz; row++) {
        int half;
        if (row < sz / 3) {
            half = (sz * 38) / 100;
        } else {
            int rem = sz - row;
            half = ((sz * 38) / 100) * rem / ((sz * 2) / 3);
        }
        if (half > 0) {
            gfx_fill_rect(cx - half, y + row, half * 2, 1, primary);
            if (row < 3 || row >= sz - 3) {
                gfx_fill_rect(cx - half, y + row, half * 2, 1, accent);
            } else {
                gfx_fill_rect(cx - half, y + row, 2, 1, accent);
                gfx_fill_rect(cx + half - 2, y + row, 2, 1, accent);
            }
        }
    }
    /* Crisp inner checkmark */
    int sy = y + sz / 2;
    for (int i = 0; i < sz / 5; i++) {
        gfx_fill_rect(cx - sz / 6 + i, sy + i, 2, 2, 0xFFFFFF);
    }
    for (int i = 0; i < sz / 3; i++) {
        gfx_fill_rect(cx - sz / 6 + sz / 5 + i, sy + sz / 5 - i, 2, 2, 0xFFFFFF);
    }
}

void gfx_draw_icon(int x, int y, int sz, gui_icon_t icon, uint32_t primary, uint32_t accent) {
    switch (icon) {
        case ICON_SHIELD:
            draw_shield_shape(x, y, sz, primary, accent);
            break;
        case ICON_FOLDER:
            gfx_round_rect(x + 2, y + sz / 6, sz / 2, sz / 4, 2, accent);
            gfx_round_rect(x + 2, y + sz / 4, sz - 4, (sz * 2) / 3, 4, primary);
            gfx_fill_rect(x + 4, y + sz / 3, sz - 8, 2, 0xFFE599);
            break;
        case ICON_NETWORK:
            gfx_circle_outline(x + sz / 2, y + sz / 2, sz / 2 - 2, primary);
            gfx_circle_outline(x + sz / 2, y + sz / 2, sz / 3, accent);
            gfx_circle(x + sz / 2, y + sz / 2, sz / 8, 0xFFFFFF);
            gfx_fill_rect(x + sz / 2, y + 4, 2, sz / 2 - 4, accent);
            break;
        case ICON_LOCK:
            gfx_circle_outline(x + sz / 2, y + sz / 3, sz / 5, accent);
            gfx_round_rect(x + sz / 5, y + sz / 3, (sz * 3) / 5, (sz * 3) / 5, 4, primary);
            gfx_circle(x + sz / 2, y + (sz * 3) / 5, sz / 10, 0x0B1220);
            break;
        case ICON_TERMINAL:
            gfx_round_rect(x + 2, y + 4, sz - 4, sz - 8, 4, 0x0F172A);
            gfx_round_rect_outline(x + 2, y + 4, sz - 4, sz - 8, 4, primary);
            if (sz >= 28) {
                gfx_text(x + sz / 5, y + sz / 3, ">_", accent, 2);
            } else {
                gfx_fill_rect(x + sz / 4, y + sz / 2 - 3, 2, 2, accent);
                gfx_fill_rect(x + sz / 4 + 2, y + sz / 2 - 1, 2, 2, accent);
                gfx_fill_rect(x + sz / 4, y + sz / 2 + 1, 2, 2, accent);
                gfx_fill_rect(x + sz / 2 + 1, y + sz / 2 + 1, sz / 4, 2, accent);
            }
            break;
        case ICON_NOTEPAD:
            gfx_round_rect(x + sz / 6, y + 2, (sz * 2) / 3, sz - 4, 3, 0xF1F5F9);
            gfx_fill_rect(x + sz / 6, y + 2, (sz * 2) / 3, sz / 5, primary);
            for (int r = 0; r < 3; r++) {
                gfx_fill_rect(x + sz / 4, y + sz / 3 + r * (sz / 6), sz / 2, 2, 0x64748B);
            }
            break;
        case ICON_SETTINGS:
            gfx_circle(x + sz / 2, y + sz / 2, sz / 2 - 4, primary);
            gfx_circle(x + sz / 2, y + sz / 2, sz / 5, accent);
            gfx_circle(x + sz / 2, y + sz / 2, sz / 10, 0x0B1220);
            break;
        case ICON_MONITOR:
            gfx_round_rect(x + 2, y + 4, sz - 4, (sz * 2) / 3, 3, 0x0F172A);
            gfx_round_rect_outline(x + 2, y + 4, sz - 4, (sz * 2) / 3, 3, primary);
            gfx_fill_rect(x + 6, y + sz / 2, sz / 5, 3, accent);
            gfx_fill_rect(x + sz / 3, y + sz / 3, 3, sz / 4, accent);
            gfx_fill_rect(x + sz / 2, y + sz / 4, 3, sz / 3, 0x50FA7B);
            gfx_fill_rect(x + (sz * 2) / 3, y + sz / 2 - 2, sz / 5, 3, accent);
            gfx_fill_rect(x + sz / 3, y + (sz * 2) / 3 + 5, sz / 3, 3, primary);
            break;
        case ICON_POWER:
            gfx_circle_outline(x + sz / 2, y + sz / 2 + 1, sz / 3, primary);
            gfx_fill_rect(x + sz / 2 - 1, y + 3, 3, sz / 3, accent);
            break;
        case ICON_USER:
            gfx_circle(x + sz / 2, y + sz / 3, sz / 5, primary);
            gfx_round_rect(x + sz / 5, y + sz / 2 + 2, (sz * 3) / 5, sz / 3, 5, accent);
            break;
        case ICON_FILE:
            gfx_round_rect(x + 3, y + 2, sz - 6, sz - 4, 2, 0xCBD5E1);
            gfx_fill_rect(x + 5, y + sz / 3, sz - 10, 2, 0x475569);
            gfx_fill_rect(x + 5, y + sz / 2, sz - 12, 2, 0x475569);
            break;
        case ICON_CHECK:
            gfx_circle(x + sz / 2, y + sz / 2, sz / 2 - 2, primary);
            gfx_text(x + sz / 3, y + sz / 3, "V", 0xFFFFFF, 1);
            break;
        case ICON_AI: {
            int cx = x + sz / 2, cy = y + sz / 2;
            gfx_round_rect(x + 2, y + 2, sz - 4, sz - 4, sz / 4, 0x1E1B4B);
            gfx_round_rect_outline(x + 2, y + 2, sz - 4, sz - 4, sz / 4, primary);
            /* Crisp 4-point AI sparkle star */
            int r = sz / 3;
            gfx_fill_rect(cx - 1, cy - r, 3, r * 2 + 1, accent);
            gfx_fill_rect(cx - r, cy - 1, r * 2 + 1, 3, accent);
            gfx_circle(cx, cy, MAX(2, sz / 7), 0xFFFFFF);
            gfx_circle(cx + sz / 4, cy - sz / 4, MAX(1, sz / 12), primary);
            break;
        }
    }
}

/* Crisp Windows-style white arrow cursor with dark outline */
static const char *g_cursor_art[16] = {
    "X               ",
    "XX              ",
    "X.X             ",
    "X..X            ",
    "X...X           ",
    "X....X          ",
    "X.....X         ",
    "X......X        ",
    "X.......X       ",
    "X........X      ",
    "X.....XXXXX     ",
    "X..X..X         ",
    "X.X X..X        ",
    "XX  X..X        ",
    "X    X..X       ",
    "     XXX        "
};

void gfx_draw_cursor(int x, int y) {
    for (int row = 0; row < 16; row++) {
        for (int col = 0; col < 16; col++) {
            char ch = g_cursor_art[row][col];
            if (ch == 'X') gfx_pixel(x + col, y + row, 0x05070B);
            else if (ch == '.') gfx_pixel(x + col, y + row, 0xFFFFFF);
        }
    }
}

void gfx_present(void) {
    uint32_t *fb = fb_raw_ptr();
    if (!fb || !g_bb) return;
    uint32_t pitch = fb_pitch_pixels();
    if (pitch == (uint32_t)g_w && ((g_w & 1) == 0)) {
        uint64_t *d = (uint64_t *)fb;
        const uint64_t *s = (const uint64_t *)g_bb;
        size_t n = ((size_t)g_w * (size_t)g_h) / 2;
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else {
        for (int row = 0; row < g_h; row++) {
            uint64_t *d = (uint64_t *)(fb + (uint64_t)row * pitch);
            const uint64_t *s = (const uint64_t *)(g_bb + (size_t)row * g_w);
            size_t n = (size_t)g_w / 2;
            for (size_t i = 0; i < n; i++) d[i] = s[i];
        }
    }
}
