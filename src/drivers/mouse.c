#include <bastion/drivers.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>

#define PS2_DATA 0x60
#define PS2_STAT 0x64

static volatile mouse_state_t g_mouse;
static int g_max_w = 1024;
static int g_max_h = 768;
static bool g_present = false;

static uint8_t g_cycle = 0;
static uint8_t g_pkt[3];
static bool g_prev_left = false;
static bool g_prev_right = false;

static void ps2_wait_write(void) {
    for (int i = 0; i < 100000; i++) {
        if (!(inb(PS2_STAT) & 0x02)) return;
    }
}

static void ps2_wait_read(void) {
    for (int i = 0; i < 100000; i++) {
        if (inb(PS2_STAT) & 0x01) return;
    }
}

static void mouse_write(uint8_t val) {
    ps2_wait_write();
    outb(PS2_STAT, 0xD4);
    ps2_wait_write();
    outb(PS2_DATA, val);
}

static uint8_t mouse_read(void) {
    ps2_wait_read();
    return inb(PS2_DATA);
}

static void mouse_irq_handler(interrupt_frame_t *frame) {
    (void)frame;
    uint8_t status = inb(PS2_STAT);
    if (!(status & 0x01) || !(status & 0x20)) return;
    uint8_t data = inb(PS2_DATA);

    if (g_cycle == 0 && !(data & 0x08)) {
        /* Resynchronize on bit 3 (always 1 in byte 0) */
        return;
    }
    g_pkt[g_cycle++] = data;
    if (g_cycle < 3) return;
    g_cycle = 0;

    uint8_t b0 = g_pkt[0];
    if (b0 & 0xC0) return; /* Discard overflow packets */

    int dx = (int)g_pkt[1];
    int dy = (int)g_pkt[2];
    if (b0 & 0x10) dx -= 256;
    if (b0 & 0x20) dy -= 256;

    int nx = g_mouse.x + dx;
    int ny = g_mouse.y - dy; /* PS/2 Y is inverted relative to screen */
    if (nx < 0) nx = 0;
    if (ny < 0) ny = 0;
    if (nx >= g_max_w) nx = g_max_w - 1;
    if (ny >= g_max_h) ny = g_max_h - 1;

    if (nx != g_mouse.x || ny != g_mouse.y) {
        g_mouse.x = nx;
        g_mouse.y = ny;
        g_mouse.moved = true;
        uint64_t j = cpu_rdtsc() ^ ((uint64_t)nx << 16) ^ (uint64_t)ny;
        csprng_add_entropy(&j, sizeof(j));
    }

    bool l = (b0 & 0x01) != 0;
    bool r = (b0 & 0x02) != 0;
    if (l && !g_prev_left)  g_mouse.left_pressed = true;
    if (!l && g_prev_left)  g_mouse.left_released = true;
    if (r && !g_prev_right) g_mouse.right_pressed = true;
    g_mouse.left = l;
    g_mouse.right = r;
    g_prev_left = l;
    g_prev_right = r;
}

void mouse_init(int max_w, int max_h) {
    g_max_w = max_w > 0 ? max_w : 1024;
    g_max_h = max_h > 0 ? max_h : 768;
    g_mouse.x = g_max_w / 2;
    g_mouse.y = g_max_h / 2;
    g_mouse.left = g_mouse.right = false;
    g_mouse.left_pressed = g_mouse.left_released = g_mouse.right_pressed = false;
    g_mouse.moved = false;
    g_cycle = 0;

    /* Enable auxiliary PS/2 device */
    ps2_wait_write();
    outb(PS2_STAT, 0xA8);

    /* Enable IRQ12 in controller command byte */
    ps2_wait_write();
    outb(PS2_STAT, 0x20);
    ps2_wait_read();
    uint8_t cmd = inb(PS2_DATA);
    cmd |= 0x02;  /* Enable IRQ12 */
    cmd &= ~0x20; /* Enable mouse clock */
    ps2_wait_write();
    outb(PS2_STAT, 0x60);
    ps2_wait_write();
    outb(PS2_DATA, cmd);

    /* Set defaults & enable packet streaming */
    mouse_write(0xF6);
    (void)mouse_read();
    mouse_write(0xF4);
    uint8_t ack = mouse_read();
    g_present = (ack == 0xFA);

    irq_register_handler(12, mouse_irq_handler);
    pic_clear_mask(2);  /* Cascade */
    pic_clear_mask(12); /* Mouse IRQ12 */
}

bool mouse_is_present(void) { return g_present; }

void mouse_get_state(mouse_state_t *out) {
    uint64_t flags = irq_save();
    out->x = g_mouse.x;
    out->y = g_mouse.y;
    out->left = g_mouse.left;
    out->right = g_mouse.right;
    out->left_pressed = g_mouse.left_pressed;
    out->left_released = g_mouse.left_released;
    out->right_pressed = g_mouse.right_pressed;
    out->moved = g_mouse.moved;
    irq_restore(flags);
}

bool mouse_has_event(void) {
    return g_mouse.moved || g_mouse.left_pressed || g_mouse.left_released || g_mouse.right_pressed;
}

void mouse_consume_events(void) {
    uint64_t flags = irq_save();
    g_mouse.moved = false;
    g_mouse.left_pressed = false;
    g_mouse.left_released = false;
    g_mouse.right_pressed = false;
    irq_restore(flags);
}
