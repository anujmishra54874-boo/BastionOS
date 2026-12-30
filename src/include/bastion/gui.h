#ifndef BASTION_GUI_H
#define BASTION_GUI_H

#include <bastion/types.h>

typedef enum {
    ICON_SHIELD = 0,
    ICON_FOLDER,
    ICON_NETWORK,
    ICON_LOCK,
    ICON_TERMINAL,
    ICON_NOTEPAD,
    ICON_SETTINGS,
    ICON_MONITOR,
    ICON_POWER,
    ICON_USER,
    ICON_FILE,
    ICON_CHECK,
    ICON_AI
} gui_icon_t;

typedef enum {
    DT_THEME_MIDNIGHT = 0, /* Modern Windows-11-style deep blue */
    DT_THEME_EMERALD  = 1, /* Sleek cyber-security emerald */
    DT_THEME_SLATE    = 2, /* Crisp minimal slate */
    DT_THEME_AMBER    = 3  /* Warm amber dark */
} dt_theme_t;

/* Double-buffered 2D graphics engine */
bool     gfx_init(void);
int      gfx_width(void);
int      gfx_height(void);
void     gfx_clear(uint32_t color);
void     gfx_pixel(int x, int y, uint32_t color);
void     gfx_blend_pixel(int x, int y, uint32_t color, uint8_t alpha);
void     gfx_fill_rect(int x, int y, int w, int h, uint32_t color);
void     gfx_fill_rect_alpha(int x, int y, int w, int h, uint32_t color, uint8_t alpha);
void     gfx_rect_outline(int x, int y, int w, int h, uint32_t color);
void     gfx_round_rect(int x, int y, int w, int h, int r, uint32_t color);
void     gfx_round_rect_outline(int x, int y, int w, int h, int r, uint32_t color);
void     gfx_shadow(int x, int y, int w, int h, int spread);
void     gfx_gradient_v(int x, int y, int w, int h, uint32_t c_top, uint32_t c_bot);
void     gfx_circle(int cx, int cy, int r, uint32_t color);
void     gfx_circle_outline(int cx, int cy, int r, uint32_t color);
void     gfx_char(int x, int y, char c, uint32_t color, int scale);
void     gfx_text(int x, int y, const char *s, uint32_t color, int scale);
void     gfx_text_clipped(int x, int y, const char *s, uint32_t color, int scale, int max_chars);
void     gfx_text_shadow(int x, int y, const char *s, uint32_t color, int scale);
void     gfx_draw_icon(int x, int y, int size, gui_icon_t icon, uint32_t primary, uint32_t accent);
void     gfx_draw_cursor(int x, int y);
void     gfx_present(void);

/* Windows-style Desktop Environment */
void desktop_main(void);

#endif /* BASTION_GUI_H */
