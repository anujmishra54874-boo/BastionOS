#include <bastion/arch.h>
#include <bastion/string.h>

static cpu_info_t g_cpu;

static inline void cpuid(uint32_t leaf, uint32_t subleaf,
                         uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile ("cpuid"
                      : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                      : "a"(leaf), "c"(subleaf));
}

uint64_t cpu_read_cr0(void) {
    uint64_t v;
    __asm__ volatile ("mov %%cr0, %0" : "=r"(v));
    return v;
}

static void cpu_write_cr0(uint64_t v) {
    __asm__ volatile ("mov %0, %%cr0" : : "r"(v) : "memory");
}

uint64_t cpu_read_cr2(void) {
    uint64_t v;
    __asm__ volatile ("mov %%cr2, %0" : "=r"(v));
    return v;
}

uint64_t cpu_read_cr3(void) {
    uint64_t v;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(v));
    return v;
}

void cpu_write_cr3(uint64_t val) {
    __asm__ volatile ("mov %0, %%cr3" : : "r"(val) : "memory");
}

uint64_t cpu_read_cr4(void) {
    uint64_t v;
    __asm__ volatile ("mov %%cr4, %0" : "=r"(v));
    return v;
}

static void cpu_write_cr4(uint64_t v) {
    __asm__ volatile ("mov %0, %%cr4" : : "r"(v) : "memory");
}

uint64_t cpu_read_msr(uint32_t msr) {
    uint32_t lo, hi;
    __asm__ volatile ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

void cpu_write_msr(uint32_t msr, uint64_t val) {
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFF);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile ("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

uint64_t cpu_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

bool cpu_rdrand64(uint64_t *out) {
    if (!g_cpu.has_rdrand) return false;
    unsigned char ok = 0;
    uint64_t val = 0;
    for (int i = 0; i < 10; i++) {
        __asm__ volatile (".byte 0x48, 0x0F, 0xC7, 0xF0; setc %1"
                          : "=a"(val), "=qm"(ok));
        if (ok) {
            *out = val;
            return true;
        }
    }
    return false;
}

bool cpu_rdseed64(uint64_t *out) {
    if (!g_cpu.has_rdseed) return false;
    unsigned char ok = 0;
    uint64_t val = 0;
    for (int i = 0; i < 10; i++) {
        __asm__ volatile (".byte 0x48, 0x0F, 0xC7, 0xF8; setc %1"
                          : "=a"(val), "=qm"(ok));
        if (ok) {
            *out = val;
            return true;
        }
    }
    return false;
}

void cpu_stac(void) {
    if (g_cpu.smap_enabled) {
        __asm__ volatile (".byte 0x0F, 0x01, 0xCB" : : : "memory");
    }
}

void cpu_clac(void) {
    if (g_cpu.smap_enabled) {
        __asm__ volatile (".byte 0x0F, 0x01, 0xCA" : : : "memory");
    }
}

void cpu_invlpg(uint64_t addr) {
    __asm__ volatile ("invlpg (%0)" : : "r"(addr) : "memory");
}

void cpu_init(void) {
    memset(&g_cpu, 0, sizeof(g_cpu));

    uint32_t max_leaf = 0, eax, ebx, ecx, edx;
    cpuid(0, 0, &max_leaf, &ebx, &ecx, &edx);
    memcpy(&g_cpu.vendor[0], &ebx, 4);
    memcpy(&g_cpu.vendor[4], &edx, 4);
    memcpy(&g_cpu.vendor[8], &ecx, 4);
    g_cpu.vendor[12] = '\0';

    if (max_leaf >= 1) {
        cpuid(1, 0, &eax, &ebx, &ecx, &edx);
        g_cpu.has_apic   = (edx & (1U << 9)) != 0;
        g_cpu.has_tsc    = (edx & (1U << 4)) != 0;
        g_cpu.has_sse2   = (edx & (1U << 26)) != 0;
        g_cpu.has_rdrand = (ecx & (1U << 30)) != 0;
    }

    if (max_leaf >= 7) {
        cpuid(7, 0, &eax, &ebx, &ecx, &edx);
        g_cpu.has_smep   = (ebx & (1U << 7)) != 0;
        g_cpu.has_smap   = (ebx & (1U << 20)) != 0;
        g_cpu.has_rdseed = (ebx & (1U << 18)) != 0;
        g_cpu.has_umip   = (ecx & (1U << 2)) != 0;
    }

    uint32_t max_ext = 0;
    cpuid(0x80000000, 0, &max_ext, &ebx, &ecx, &edx);
    if (max_ext >= 0x80000001) {
        cpuid(0x80000001, 0, &eax, &ebx, &ecx, &edx);
        g_cpu.has_nx        = (edx & (1U << 20)) != 0;
        g_cpu.has_1gb_pages = (edx & (1U << 26)) != 0;
        g_cpu.has_syscall   = (edx & (1U << 11)) != 0;
    }
    if (max_ext >= 0x80000004) {
        uint32_t *b = (uint32_t *)g_cpu.brand;
        cpuid(0x80000002, 0, &b[0], &b[1], &b[2], &b[3]);
        cpuid(0x80000003, 0, &b[4], &b[5], &b[6], &b[7]);
        cpuid(0x80000004, 0, &b[8], &b[9], &b[10], &b[11]);
        g_cpu.brand[48] = '\0';
    } else {
        strlcpy(g_cpu.brand, "Generic x86_64 Processor", sizeof(g_cpu.brand));
    }
    if (max_ext >= 0x80000008) {
        cpuid(0x80000008, 0, &eax, &ebx, &ecx, &edx);
        g_cpu.max_phys_bits = eax & 0xFF;
    } else {
        g_cpu.max_phys_bits = 36;
    }

    /* Enforce hardware security protections */
    uint64_t cr0 = cpu_read_cr0();
    cr0 |= (1ULL << 16); /* CR0.WP: Write-Protect in Ring 0 */
    cpu_write_cr0(cr0);
    g_cpu.has_wp = true;
    g_cpu.wp_enabled = true;

    uint64_t efer = cpu_read_msr(MSR_EFER);
    if (g_cpu.has_nx && !(efer & (1ULL << 11))) {
        efer |= (1ULL << 11);
        cpu_write_msr(MSR_EFER, efer);
    }
    g_cpu.nx_enabled = (cpu_read_msr(MSR_EFER) & (1ULL << 11)) != 0;

    uint64_t cr4 = cpu_read_cr4();
    if (g_cpu.has_smep) {
        cr4 |= (1ULL << 20); /* CR4.SMEP: block Ring 0 exec of user pages */
    }
    if (g_cpu.has_smap) {
        cr4 |= (1ULL << 21); /* CR4.SMAP: block unintended Ring 0 access of user pages */
    }
    if (g_cpu.has_umip) {
        cr4 |= (1ULL << 11); /* CR4.UMIP: block SGDT/SIDT/SLDT/SMSW/STR in Ring 3 */
    }
    cpu_write_cr4(cr4);

    cr4 = cpu_read_cr4();
    g_cpu.smep_enabled = (cr4 & (1ULL << 20)) != 0;
    g_cpu.smap_enabled = (cr4 & (1ULL << 21)) != 0;
    g_cpu.umip_enabled = (cr4 & (1ULL << 11)) != 0;
}

const cpu_info_t *cpu_get_info(void) {
    return &g_cpu;
}

void cpu_reboot(void) {
    cli();
    /* Try 8042 keyboard controller reset */
    uint8_t good = 0x02;
    for (int i = 0; i < 100000 && (good & 0x02); i++) {
        good = inb(0x64);
    }
    outb(0x64, 0xFE);
    /* Fallback: QEMU/standard PCI reset port 0xCF9 */
    outb(0xCF9, 0x06);
    /* Last resort: triple fault */
    struct PACKED { uint16_t lim; uint64_t base; } null_idt = { 0, 0 };
    __asm__ volatile ("lidt %0; int $3" : : "m"(null_idt));
    for (;;) cpu_hlt();
}
