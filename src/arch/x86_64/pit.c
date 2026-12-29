#include <bastion/arch.h>
#include <bastion/kernel.h>
#include <bastion/drivers.h>

#define PIT_BASE_HZ  1193182U
#define PIT_CH0_DATA 0x40
#define PIT_CMD      0x43

static volatile uint64_t g_ticks = 0;
static uint32_t g_hz = 1000;

static void pit_irq_handler(interrupt_frame_t *frame) {
    (void)frame;
    g_ticks++;
    sched_tick();
}

void pit_init(uint32_t hz) {
    if (hz == 0 || hz > 1000) hz = 1000;
    g_hz = hz;
    uint32_t divisor = PIT_BASE_HZ / hz;
    if (divisor < 1) divisor = 1;
    if (divisor > 65535) divisor = 65535;

    outb(PIT_CMD, 0x36); /* Channel 0, lobyte/hibyte, rate generator */
    outb(PIT_CH0_DATA, (uint8_t)(divisor & 0xFF));
    outb(PIT_CH0_DATA, (uint8_t)((divisor >> 8) & 0xFF));

    irq_register_handler(0, pit_irq_handler);
    pic_clear_mask(0);
}

uint64_t pit_ticks(void) {
    return g_ticks;
}

uint64_t pit_uptime_ms(void) {
    return (g_ticks * 1000ULL) / (uint64_t)g_hz;
}

void pit_sleep_ms(uint64_t ms) {
    uint64_t target = pit_uptime_ms() + ms;
    while (pit_uptime_ms() < target) {
        serial_poll();
        e1000_poll();
        uint64_t flags;
        __asm__ volatile ("pushfq; popq %0" : "=r"(flags));
        if (flags & (1ULL << 9)) cpu_hlt();
        else cpu_relax();
    }
}
