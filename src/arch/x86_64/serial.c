#include <bastion/arch.h>

#define COM1_BASE 0x3F8
#define SERIAL_RX_BUF 256

static volatile uint8_t rx_buf[SERIAL_RX_BUF];
static volatile uint32_t rx_head = 0;
static volatile uint32_t rx_tail = 0;
static bool serial_ready = false;

void serial_init(void) {
    outb(COM1_BASE + 1, 0x00); /* Disable interrupts during setup */
    outb(COM1_BASE + 3, 0x80); /* Enable DLAB */
    outb(COM1_BASE + 0, 0x01); /* 115200 baud (divisor 1) */
    outb(COM1_BASE + 1, 0x00);
    outb(COM1_BASE + 3, 0x03); /* 8N1 */
    outb(COM1_BASE + 2, 0xC7); /* Enable FIFO, clear, 14-byte threshold */
    outb(COM1_BASE + 4, 0x0B); /* IRQs enabled, RTS/DSR set */

    /* Quick loopback sanity test */
    outb(COM1_BASE + 4, 0x1E);
    outb(COM1_BASE + 0, 0xAE);
    if (inb(COM1_BASE + 0) != 0xAE) {
        serial_ready = false;
        return;
    }
    outb(COM1_BASE + 4, 0x0F); /* Normal mode */
    serial_ready = true;
}

static bool serial_tx_empty(void) {
    return (inb(COM1_BASE + 5) & 0x20) != 0;
}

void serial_putc(char c) {
    if (!serial_ready) return;
    if (c == '\n') {
        for (int i = 0; i < 100000 && !serial_tx_empty(); i++) cpu_relax();
        outb(COM1_BASE + 0, '\r');
    }
    for (int i = 0; i < 100000 && !serial_tx_empty(); i++) cpu_relax();
    outb(COM1_BASE + 0, (uint8_t)c);
}

void serial_puts(const char *s) {
    while (*s) serial_putc(*s++);
}

void serial_write(const char *data, size_t len) {
    for (size_t i = 0; i < len; i++) serial_putc(data[i]);
}

void serial_poll(void) {
    if (!serial_ready) return;
    while (inb(COM1_BASE + 5) & 0x01) {
        uint8_t ch = inb(COM1_BASE + 0);
        uint32_t next = (rx_head + 1) % SERIAL_RX_BUF;
        if (next != rx_tail) {
            rx_buf[rx_head] = ch;
            rx_head = next;
        }
    }
}

bool serial_has_data(void) {
    serial_poll();
    return rx_head != rx_tail;
}

char serial_getc_nonblock(void) {
    serial_poll();
    if (rx_head == rx_tail) return 0;
    uint8_t ch = rx_buf[rx_tail];
    rx_tail = (rx_tail + 1) % SERIAL_RX_BUF;
    return (char)ch;
}
