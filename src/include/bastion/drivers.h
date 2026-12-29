#ifndef BASTION_DRIVERS_H
#define BASTION_DRIVERS_H

#include <bastion/types.h>
#include <bastion/multiboot2.h>

/* Color theme enum */
typedef enum {
    THEME_CYBER_DARK = 0,
    THEME_MATRIX     = 1,
    THEME_AMBER      = 2,
    THEME_OCEAN      = 3
} console_theme_t;

/* VGA text mode */
void vga_init(void);
void vga_clear(void);
void vga_putc(char c, uint8_t attr);
void vga_set_cursor(int row, int col);
void vga_write_at(int row, int col, const char *s, uint8_t attr);

/* 32-bit Linear Framebuffer */
bool fb_init(const mb2_tag_fb_t *tag);
bool fb_is_active(void);
uint32_t fb_width(void);
uint32_t fb_height(void);
int  fb_cols(void);
int  fb_rows(void);
void fb_set_theme(console_theme_t theme);
void fb_clear(uint32_t bg);
void fb_fill_rect(int x, int y, int w, int h, uint32_t color);
void fb_draw_char(int col, int row, char c, uint32_t fg, uint32_t bg);
void fb_scroll_up(uint32_t bg);
void fb_draw_cursor(int col, int row, uint32_t color);
void fb_draw_status_bar(const char *left, const char *right);
uint32_t *fb_raw_ptr(void);
uint32_t  fb_pitch_pixels(void);

/* PS/2 Mouse */
typedef struct {
    int  x;
    int  y;
    bool left;
    bool right;
    bool left_pressed;
    bool left_released;
    bool right_pressed;
    bool moved;
} mouse_state_t;

void mouse_init(int max_w, int max_h);
void mouse_get_state(mouse_state_t *out);
void mouse_consume_events(void);
bool mouse_has_event(void);
bool mouse_is_present(void);

/* Unified console */
void console_init(const mb2_tag_fb_t *fb_tag, bool no_fb);
void console_putc(char c);
void console_puts(const char *s);
void console_write(const char *s, size_t len);
void console_clear(void);
void console_set_color(uint8_t fg_ansi, uint8_t bg_ansi);
void console_reset_color(void);
void console_set_theme(console_theme_t theme);
console_theme_t console_get_theme(void);
void console_update_status(void);
int  console_getc(void);          /* Blocking read from PS/2 keyboard or COM1 serial */
int  console_getc_nonblock(void); /* Non-blocking read, -1 if empty */
void console_push_char(char c);   /* Feed from keyboard/serial */
void console_set_echo(bool enabled);
void console_set_output_capture(char *buf, size_t cap, size_t *len_out);

/* Special key codes returned by console_getc / keyboard */
#define KEY_UP    0x100
#define KEY_DOWN  0x101
#define KEY_LEFT  0x102
#define KEY_RIGHT 0x103
#define KEY_HOME  0x104
#define KEY_END   0x105
#define KEY_DEL   0x106
#define KEY_PGUP  0x107
#define KEY_PGDN  0x108

/* PS/2 Keyboard */
void keyboard_init(void);
bool keyboard_has_key(void);
int  keyboard_get_key(void);

/* CMOS Real-Time Clock */
typedef struct {
    uint16_t year;
    uint8_t  month;
    uint8_t  day;
    uint8_t  hour;
    uint8_t  minute;
    uint8_t  second;
} rtc_time_t;

void     rtc_read_utc(rtc_time_t *t);
uint64_t rtc_unix_epoch(void);
void     rtc_format_iso(const rtc_time_t *t, char *buf, size_t size);

/* PCI Bus */
#define PCI_MAX_DEVICES 64

typedef struct {
    uint8_t  bus;
    uint8_t  slot;
    uint8_t  func;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t  class_code;
    uint8_t  subclass;
    uint8_t  prog_if;
    uint8_t  irq_line;
    uint32_t bar[6];
} pci_device_t;

void     pci_init(void);
uint32_t pci_read32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset);
void     pci_write32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset, uint32_t val);
uint16_t pci_read16(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset);
void     pci_write16(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset, uint16_t val);
int      pci_device_count(void);
const pci_device_t *pci_get_device(int idx);
const pci_device_t *pci_find_device(uint16_t vendor, uint16_t device);
const char *pci_class_name(uint8_t class_code, uint8_t subclass);

/* ACPI / Power management */
void acpi_init(const void *rsdp_ptr);
void acpi_poweroff(void);
bool acpi_has_rsdp(void);

/* Intel e1000 Gigabit NIC */
bool e1000_init(void);
bool e1000_is_present(void);
bool e1000_link_up(void);
void e1000_get_mac(uint8_t mac[6]);
int  e1000_send(const void *frame, size_t len);
void e1000_poll(void);
void e1000_set_promisc(bool enabled);
bool e1000_get_promisc(void);
void e1000_get_stats(uint64_t *rx_pkts, uint64_t *tx_pkts, uint64_t *rx_bytes, uint64_t *tx_bytes, uint64_t *rx_drops);

#endif /* BASTION_DRIVERS_H */
