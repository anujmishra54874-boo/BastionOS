#include <bastion/drivers.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>
#include <bastion/string.h>

#define KBD_DATA_PORT 0x60
#define KBD_BUF_SIZE  128

static volatile int g_kbd_buf[KBD_BUF_SIZE];
static volatile uint32_t g_head = 0;
static volatile uint32_t g_tail = 0;

static bool g_shift = false;
static bool g_ctrl  = false;
static bool g_caps  = false;
static bool g_e0    = false;

static const char sc_normal[128] = {
    0,  27, '1','2','3','4','5','6','7','8','9','0','-','=','\b',
    '\t','q','w','e','r','t','y','u','i','o','p','[',']','\n',
    0,  'a','s','d','f','g','h','j','k','l',';','\'','`',
    0,  '\\','z','x','c','v','b','n','m',',','.','/', 0,
    '*', 0, ' ', 0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    '-',0,0,0,'+',0,0,0,0,0,0,0,0,0,0,0
};

static const char sc_shift[128] = {
    0,  27, '!','@','#','$','%','^','&','*','(',')','_','+','\b',
    '\t','Q','W','E','R','T','Y','U','I','O','P','{','}','\n',
    0,  'A','S','D','F','G','H','J','K','L',':','"','~',
    0,  '|','Z','X','C','V','B','N','M','<','>','?', 0,
    '*', 0, ' ', 0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    '-',0,0,0,'+',0,0,0,0,0,0,0,0,0,0,0
};

static void kbd_push(int key) {
    uint32_t next = (g_head + 1) % KBD_BUF_SIZE;
    if (next != g_tail) {
        g_kbd_buf[g_head] = key;
        g_head = next;
    }
}

static void kbd_irq_handler(interrupt_frame_t *frame) {
    (void)frame;
    uint8_t sc = inb(KBD_DATA_PORT);

    /* Feed interrupt timing jitter into CSPRNG entropy pool */
    uint64_t tsc = cpu_rdtsc() ^ ((uint64_t)sc << 8);
    csprng_add_entropy(&tsc, sizeof(tsc));

    if (sc == 0xE0) {
        g_e0 = true;
        return;
    }
    bool released = (sc & 0x80) != 0;
    uint8_t code = sc & 0x7F;

    if (g_e0) {
        g_e0 = false;
        if (!released) {
            switch (code) {
                case 0x48: kbd_push(KEY_UP); break;
                case 0x50: kbd_push(KEY_DOWN); break;
                case 0x4B: kbd_push(KEY_LEFT); break;
                case 0x4D: kbd_push(KEY_RIGHT); break;
                case 0x47: kbd_push(KEY_HOME); break;
                case 0x4F: kbd_push(KEY_END); break;
                case 0x53: kbd_push(KEY_DEL); break;
                case 0x49: kbd_push(KEY_PGUP); break;
                case 0x51: kbd_push(KEY_PGDN); break;
                default: break;
            }
        }
        return;
    }

    if (code == 0x2A || code == 0x36) { g_shift = !released; return; }
    if (code == 0x1D) { g_ctrl = !released; return; }
    if (code == 0x3A && !released) { g_caps = !g_caps; return; }

    if (released) return;

    char ch = g_shift ? sc_shift[code] : sc_normal[code];
    if (!ch) return;

    if (g_caps && isalpha((uint8_t)ch)) {
        ch = isupper((uint8_t)ch) ? (char)tolower((uint8_t)ch) : (char)toupper((uint8_t)ch);
    }
    if (g_ctrl && isalpha((uint8_t)ch)) {
        ch = (char)(tolower((uint8_t)ch) - 'a' + 1); /* Ctrl-C = 3, Ctrl-L = 12, etc. */
    }
    kbd_push((int)(unsigned char)ch);
}

void keyboard_init(void) {
    /* Flush any pending byte in 8042 buffer */
    while (inb(0x64) & 0x01) {
        (void)inb(KBD_DATA_PORT);
    }
    irq_register_handler(1, kbd_irq_handler);
    pic_clear_mask(1);
}

bool keyboard_has_key(void) {
    return g_head != g_tail;
}

int keyboard_get_key(void) {
    if (g_head == g_tail) return -1;
    int k = g_kbd_buf[g_tail];
    g_tail = (g_tail + 1) % KBD_BUF_SIZE;
    return k;
}
