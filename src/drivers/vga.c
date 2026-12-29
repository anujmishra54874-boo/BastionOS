#include <bastion/drivers.h>
#include <bastion/string.h>

#define VGA_WIDTH  80
#define VGA_HEIGHT 25
#define VGA_BASE   ((volatile uint16_t *)phys_to_virt(0xB8000ULL))

static int vga_row = 1; /* Row 0 reserved for status bar */
static int vga_col = 0;

static void vga_enable_cursor(uint8_t start, uint8_t end) {
    outb(0x3D4, 0x0A);
    outb(0x3D5, (uint8_t)((inb(0x3D5) & 0xC0) | start));
    outb(0x3D4, 0x0B);
    outb(0x3D5, (uint8_t)((inb(0x3D5) & 0xE0) | end));
}

void vga_set_cursor(int row, int col) {
    if (row < 0) row = 0;
    if (row >= VGA_HEIGHT) row = VGA_HEIGHT - 1;
    if (col < 0) col = 0;
    if (col >= VGA_WIDTH) col = VGA_WIDTH - 1;
    uint16_t pos = (uint16_t)(row * VGA_WIDTH + col);
    outb(0x3D4, 0x0F);
    outb(0x3D5, (uint8_t)(pos & 0xFF));
    outb(0x3D4, 0x0E);
    outb(0x3D5, (uint8_t)((pos >> 8) & 0xFF));
}

void vga_init(void) {
    vga_enable_cursor(13, 15);
    vga_clear();
}

void vga_clear(void) {
    volatile uint16_t *mem = VGA_BASE;
    for (int i = 0; i < VGA_WIDTH * VGA_HEIGHT; i++) {
        mem[i] = (uint16_t)' ' | ((uint16_t)0x07 << 8);
    }
    vga_row = 1;
    vga_col = 0;
    vga_set_cursor(vga_row, vga_col);
}

static void vga_scroll(void) {
    volatile uint16_t *mem = VGA_BASE;
    for (int r = 2; r < VGA_HEIGHT; r++) {
        for (int c = 0; c < VGA_WIDTH; c++) {
            mem[(r - 1) * VGA_WIDTH + c] = mem[r * VGA_WIDTH + c];
        }
    }
    for (int c = 0; c < VGA_WIDTH; c++) {
        mem[(VGA_HEIGHT - 1) * VGA_WIDTH + c] = (uint16_t)' ' | ((uint16_t)0x07 << 8);
    }
    vga_row = VGA_HEIGHT - 1;
}

void vga_putc(char c, uint8_t attr) {
    volatile uint16_t *mem = VGA_BASE;
    if (c == '\r') {
        vga_col = 0;
    } else if (c == '\n') {
        vga_col = 0;
        vga_row++;
    } else if (c == '\b') {
        if (vga_col > 0) {
            vga_col--;
            mem[vga_row * VGA_WIDTH + vga_col] = (uint16_t)' ' | ((uint16_t)attr << 8);
        }
    } else if (c == '\t') {
        int next = (vga_col + 4) & ~3;
        while (vga_col < next && vga_col < VGA_WIDTH) {
            mem[vga_row * VGA_WIDTH + vga_col++] = (uint16_t)' ' | ((uint16_t)attr << 8);
        }
    } else if ((uint8_t)c >= 0x20 && (uint8_t)c <= 0x7E) {
        mem[vga_row * VGA_WIDTH + vga_col++] = (uint16_t)(uint8_t)c | ((uint16_t)attr << 8);
    }
    if (vga_col >= VGA_WIDTH) {
        vga_col = 0;
        vga_row++;
    }
    if (vga_row >= VGA_HEIGHT) {
        vga_scroll();
    }
    vga_set_cursor(vga_row, vga_col);
}

void vga_write_at(int row, int col, const char *s, uint8_t attr) {
    if (row < 0 || row >= VGA_HEIGHT) return;
    volatile uint16_t *mem = VGA_BASE;
    int c = col;
    while (*s && c < VGA_WIDTH) {
        mem[row * VGA_WIDTH + c++] = (uint16_t)(uint8_t)*s++ | ((uint16_t)attr << 8);
    }
}
