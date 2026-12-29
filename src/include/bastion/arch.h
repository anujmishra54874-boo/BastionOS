#ifndef BASTION_ARCH_H
#define BASTION_ARCH_H

#include <bastion/types.h>

/* GDT selectors matching SYSCALL/SYSRET STAR MSR layout */
#define GDT_KERNEL_CS 0x08
#define GDT_KERNEL_DS 0x10
#define GDT_USER_DS   0x1B  /* index 3 (0x18) | RPL 3 */
#define GDT_USER_CS   0x23  /* index 4 (0x20) | RPL 3 */
#define GDT_TSS       0x28  /* index 5-6 (16-byte descriptor) */

/* Interrupt frame pushed by isr.asm */
typedef struct PACKED {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rbp, rdi, rsi, rdx, rcx, rbx, rax;
    uint64_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} interrupt_frame_t;

/* Per-CPU scratch structure referenced via IA32_KERNEL_GS_BASE during SYSCALL */
typedef struct PACKED {
    uint64_t kernel_rsp;   /* offset 0 */
    uint64_t user_rsp;     /* offset 8 */
} cpu_local_t;

/* CPU security / feature report */
typedef struct {
    char vendor[13];
    char brand[49];
    bool has_nx;
    bool has_wp;
    bool has_smep;
    bool has_smap;
    bool has_umip;
    bool has_rdrand;
    bool has_rdseed;
    bool has_sse2;
    bool has_apic;
    bool has_tsc;
    bool has_syscall;
    bool has_1gb_pages;
    bool nx_enabled;
    bool wp_enabled;
    bool smep_enabled;
    bool smap_enabled;
    bool umip_enabled;
    uint32_t max_phys_bits;
} cpu_info_t;

/* GDT & TSS */
void gdt_init(void);
void tss_set_rsp0(uint64_t rsp0);

/* IDT & ISRs */
void idt_init(void);
void idt_set_gate(uint8_t vec, uint64_t handler, uint16_t sel, uint8_t ist, uint8_t flags);
typedef void (*irq_handler_t)(interrupt_frame_t *frame);
void irq_register_handler(uint8_t irq, irq_handler_t handler);

/* PIC & PIT */
void pic_init(void);
void pic_send_eoi(uint8_t irq);
void pic_set_mask(uint8_t irq);
void pic_clear_mask(uint8_t irq);

void     pit_init(uint32_t hz);
uint64_t pit_ticks(void);
uint64_t pit_uptime_ms(void);
void     pit_sleep_ms(uint64_t ms);

/* CPU helpers */
void              cpu_init(void);
const cpu_info_t *cpu_get_info(void);
uint64_t          cpu_read_cr0(void);
uint64_t          cpu_read_cr2(void);
uint64_t          cpu_read_cr3(void);
uint64_t          cpu_read_cr4(void);
void              cpu_write_cr3(uint64_t val);
uint64_t          cpu_read_msr(uint32_t msr);
void              cpu_write_msr(uint32_t msr, uint64_t val);
uint64_t          cpu_rdtsc(void);
bool              cpu_rdrand64(uint64_t *out);
bool              cpu_rdseed64(uint64_t *out);
void              cpu_stac(void);
void              cpu_clac(void);
void              cpu_invlpg(uint64_t addr);
void              cpu_reboot(void);

/* MSR addresses */
#define MSR_EFER           0xC0000080U
#define MSR_STAR           0xC0000081U
#define MSR_LSTAR          0xC0000082U
#define MSR_SFMASK         0xC0000084U
#define MSR_FS_BASE        0xC0000100U
#define MSR_GS_BASE        0xC0000101U
#define MSR_KERNEL_GS_BASE 0xC0000102U

/* Serial COM1 */
void serial_init(void);
void serial_putc(char c);
void serial_puts(const char *s);
void serial_write(const char *data, size_t len);
bool serial_has_data(void);
char serial_getc_nonblock(void);
void serial_poll(void);

/* Assembly context switch / usermode entry */
void context_switch(uint64_t *old_rsp, uint64_t new_rsp);
NORETURN void enter_usermode(uint64_t entry, uint64_t user_rsp, uint64_t rflags);
extern void syscall_entry(void);
extern void isr_common_stub(void);

#endif /* BASTION_ARCH_H */
