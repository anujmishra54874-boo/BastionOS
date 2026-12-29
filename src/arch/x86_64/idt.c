#include <bastion/arch.h>
#include <bastion/kernel.h>
#include <bastion/string.h>

typedef struct PACKED {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  flags;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t reserved;
} idt_entry_t;

typedef struct PACKED {
    uint16_t limit;
    uint64_t base;
} idt_ptr_t;

static idt_entry_t idt[256] ALIGNED(16);
static idt_ptr_t   idt_ptr;
static irq_handler_t irq_handlers[16];

extern uint64_t isr_stub_table[48];
extern void isr_syscall80(void);

static const char *exc_names[32] = {
    "Divide Error (#DE)",
    "Debug (#DB)",
    "Non-Maskable Interrupt (NMI)",
    "Breakpoint (#BP)",
    "Overflow (#OF)",
    "Bound Range Exceeded (#BR)",
    "Invalid Opcode (#UD)",
    "Device Not Available (#NM)",
    "Double Fault (#DF)",
    "Coprocessor Segment Overrun",
    "Invalid TSS (#TS)",
    "Segment Not Present (#NP)",
    "Stack-Segment Fault (#SS)",
    "General Protection Fault (#GP)",
    "Page Fault (#PF)",
    "Reserved",
    "x87 Floating-Point (#MF)",
    "Alignment Check (#AC)",
    "Machine Check (#MC)",
    "SIMD Floating-Point (#XM)",
    "Virtualization (#VE)",
    "Control Protection (#CP)",
    "Reserved", "Reserved", "Reserved", "Reserved",
    "Reserved", "Reserved", "Reserved",
    "VMM Communication (#VC)",
    "Security Exception (#SX)",
    "Reserved"
};

void idt_set_gate(uint8_t vec, uint64_t handler, uint16_t sel, uint8_t ist, uint8_t flags) {
    idt[vec].offset_low  = (uint16_t)(handler & 0xFFFF);
    idt[vec].selector    = sel;
    idt[vec].ist         = ist & 0x07;
    idt[vec].flags       = flags;
    idt[vec].offset_mid  = (uint16_t)((handler >> 16) & 0xFFFF);
    idt[vec].offset_high = (uint32_t)((handler >> 32) & 0xFFFFFFFF);
    idt[vec].reserved    = 0;
}

void idt_init(void) {
    memset(idt, 0, sizeof(idt));
    memset(irq_handlers, 0, sizeof(irq_handlers));

    for (uint8_t i = 0; i < 48; i++) {
        uint8_t ist = (i == 2 || i == 8) ? 1 : 0; /* Dedicated IST1 for NMI & #DF */
        idt_set_gate(i, isr_stub_table[i], GDT_KERNEL_CS, ist, 0x8E); /* Interrupt gate, DPL=0 */
    }

    /* Legacy int 0x80 callable from Ring 3 (DPL=3 interrupt gate) */
    idt_set_gate(0x80, (uint64_t)isr_syscall80, GDT_KERNEL_CS, 0, 0xEE);

    idt_ptr.limit = (uint16_t)(sizeof(idt) - 1);
    idt_ptr.base  = (uint64_t)&idt[0];
    __asm__ volatile ("lidt %0" : : "m"(idt_ptr));
}

void irq_register_handler(uint8_t irq, irq_handler_t handler) {
    if (irq < 16) {
        irq_handlers[irq] = handler;
    }
}

void isr_handler(interrupt_frame_t *frame) {
    uint64_t vec = frame->vector;

    if (vec == 0x80) {
        frame->rax = syscall_dispatch(frame);
        return;
    }

    if (vec >= 32 && vec < 48) {
        uint8_t irq = (uint8_t)(vec - 32);
        /* Always send EOI BEFORE handler in case handler triggers context switch */
        pic_send_eoi(irq);
        if (irq_handlers[irq]) {
            irq_handlers[irq](frame);
        }
        return;
    }

    /* CPU Exception */
    const char *name = (vec < 32) ? exc_names[vec] : "Unknown Exception";
    uint64_t cr2 = (vec == 14) ? cpu_read_cr2() : 0;

    /* Ring 3 fault containment: kill only the offending user process! */
    if ((frame->cs & 3) == 3) {
        sched_kill_fault(vec, cr2, name);
    }

    /* Ring 0 exception -> forensic kernel panic */
    kernel_panic(name, frame);
}
