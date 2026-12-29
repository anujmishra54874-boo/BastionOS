#include <bastion/arch.h>
#include <bastion/string.h>

typedef struct PACKED {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t  base_mid;
    uint8_t  access;
    uint8_t  gran;
    uint8_t  base_high;
} gdt_entry_t;

typedef struct PACKED {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t  base_mid;
    uint8_t  access;
    uint8_t  gran;
    uint8_t  base_high;
    uint32_t base_upper;
    uint32_t reserved;
} gdt_tss_entry_t;

typedef struct PACKED {
    uint16_t limit;
    uint64_t base;
} gdt_ptr_t;

typedef struct PACKED {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist1;
    uint64_t ist2;
    uint64_t ist3;
    uint64_t ist4;
    uint64_t ist5;
    uint64_t ist6;
    uint64_t ist7;
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iopb_offset;
} tss64_t;

/* 7 x 8-byte slots: null, kcs, kds, uds, ucs, tss_lo, tss_hi */
static uint64_t gdt[7] ALIGNED(16);
static tss64_t  tss ALIGNED(16);
static uint8_t  ist1_stack[16384] ALIGNED(16); /* Dedicated #DF / #NMI stack */
static gdt_ptr_t gdt_ptr;

extern void gdt_load(const gdt_ptr_t *ptr);
extern void tss_load(uint16_t sel);

static void set_tss_desc(uint64_t base, uint32_t limit) {
    gdt_tss_entry_t *e = (gdt_tss_entry_t *)&gdt[5];
    e->limit_low  = (uint16_t)(limit & 0xFFFF);
    e->base_low   = (uint16_t)(base & 0xFFFF);
    e->base_mid   = (uint8_t)((base >> 16) & 0xFF);
    e->access     = 0x89; /* Present | 64-bit TSS available */
    e->gran       = (uint8_t)((limit >> 16) & 0x0F);
    e->base_high  = (uint8_t)((base >> 24) & 0xFF);
    e->base_upper = (uint32_t)((base >> 32) & 0xFFFFFFFF);
    e->reserved   = 0;
}

void gdt_init(void) {
    memset(gdt, 0, sizeof(gdt));
    memset(&tss, 0, sizeof(tss));

    /* Exact layout for SYSCALL/SYSRET STAR MSR:
     * 0x00: Null
     * 0x08: Kernel Code 64-bit (DPL=0, L=1, RX)
     * 0x10: Kernel Data 64-bit (DPL=0, RW)
     * 0x18: User Data 64-bit   (DPL=3, RW)  -> 0x1B
     * 0x20: User Code 64-bit   (DPL=3, L=1, RX) -> 0x23
     * 0x28: 64-bit TSS (16 bytes)
     */
    gdt[0] = 0x0000000000000000ULL;
    gdt[1] = 0x00AF9A000000FFFFULL; /* Kernel CS */
    gdt[2] = 0x00CF92000000FFFFULL; /* Kernel DS */
    gdt[3] = 0x00CFF2000000FFFFULL; /* User DS (DPL=3) */
    gdt[4] = 0x00AFFA000000FFFFULL; /* User CS (DPL=3) */

    tss.ist1 = (uint64_t)(ist1_stack + sizeof(ist1_stack));
    tss.iopb_offset = sizeof(tss64_t); /* Disable user I/O ports completely */

    set_tss_desc((uint64_t)&tss, (uint32_t)(sizeof(tss64_t) - 1));

    gdt_ptr.limit = (uint16_t)(sizeof(gdt) - 1);
    gdt_ptr.base  = (uint64_t)&gdt[0];

    gdt_load(&gdt_ptr);
    tss_load(GDT_TSS);
}

void tss_set_rsp0(uint64_t rsp0) {
    tss.rsp0 = rsp0;
}
