#include <bastion/mm.h>
#include <bastion/arch.h>
#include <bastion/string.h>

extern char __text_start[], __text_end[];
extern char __rodata_start[], __rodata_end[];
extern char __data_start[], __data_end[];
extern char __bss_start[], __bss_end[];

static uint64_t  g_kernel_cr3 = 0;
static uint64_t *g_kernel_pml4 = NULL;
static uint64_t  g_mmio_cursor = MMIO_VIRT_BASE;

static inline uint64_t *pt_virt(uint64_t entry) {
    return (uint64_t *)phys_to_virt(entry & PTE_ADDR_MASK);
}

static uint64_t *ensure_next_table(uint64_t *table, size_t idx, uint64_t parent_flags) {
    uint64_t entry = table[idx];
    if (entry & PTE_PRESENT) {
        if (entry & PTE_HUGE) {
            /* Split 2 MiB huge page into 512 x 4 KiB pages preserving attrs */
            uint64_t new_phys = pmm_alloc_frame();
            if (!new_phys) return NULL;
            uint64_t *new_pt = (uint64_t *)phys_to_virt(new_phys);
            uint64_t base_phys = entry & 0x000FFFFFFFE00000ULL;
            uint64_t base_flags = entry & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX);
            for (size_t i = 0; i < 512; i++) {
                new_pt[i] = (base_phys + i * PAGE_SIZE) | base_flags;
            }
            table[idx] = new_phys | PTE_PRESENT | PTE_WRITABLE | (entry & PTE_USER);
            return new_pt;
        }
        if ((parent_flags & PTE_USER) && !(entry & PTE_USER)) {
            table[idx] |= PTE_USER;
        }
        return pt_virt(entry);
    }
    uint64_t new_phys = pmm_alloc_frame();
    if (!new_phys) return NULL;
    table[idx] = new_phys | PTE_PRESENT | PTE_WRITABLE | (parent_flags & PTE_USER);
    return (uint64_t *)phys_to_virt(new_phys);
}

void vmm_init(void) {
    g_kernel_cr3  = cpu_read_cr3() & PTE_ADDR_MASK;
    g_kernel_pml4 = (uint64_t *)phys_to_virt(g_kernel_cr3);
    g_mmio_cursor = MMIO_VIRT_BASE;
}

uint64_t vmm_kernel_cr3(void) { return g_kernel_cr3; }
uint64_t *vmm_kernel_pml4(void) { return g_kernel_pml4; }

bool vmm_map_page(uint64_t *pml4, uint64_t virt, uint64_t phys, uint64_t flags) {
    uint64_t v = ALIGN_DOWN(virt, PAGE_SIZE);
    uint64_t p = ALIGN_DOWN(phys, PAGE_SIZE);

    if (!cpu_get_info()->nx_enabled) {
        flags &= ~PTE_NX;
    }

    size_t i4 = (v >> 39) & 0x1FF;
    size_t i3 = (v >> 30) & 0x1FF;
    size_t i2 = (v >> 21) & 0x1FF;
    size_t i1 = (v >> 12) & 0x1FF;

    uint64_t pflags = PTE_PRESENT | PTE_WRITABLE | (flags & PTE_USER);
    uint64_t *pdpt = ensure_next_table(pml4, i4, pflags);
    if (!pdpt) return false;
    uint64_t *pd = ensure_next_table(pdpt, i3, pflags);
    if (!pd) return false;
    uint64_t *pt = ensure_next_table(pd, i2, pflags);
    if (!pt) return false;

    pt[i1] = (p & PTE_ADDR_MASK) | (flags | PTE_PRESENT);
    cpu_invlpg(v);
    return true;
}

bool vmm_unmap_page(uint64_t *pml4, uint64_t virt) {
    uint64_t v = ALIGN_DOWN(virt, PAGE_SIZE);
    size_t i4 = (v >> 39) & 0x1FF;
    size_t i3 = (v >> 30) & 0x1FF;
    size_t i2 = (v >> 21) & 0x1FF;
    size_t i1 = (v >> 12) & 0x1FF;

    if (!(pml4[i4] & PTE_PRESENT)) return false;
    uint64_t *pdpt = pt_virt(pml4[i4]);
    if (!(pdpt[i3] & PTE_PRESENT) || (pdpt[i3] & PTE_HUGE)) return false;
    uint64_t *pd = pt_virt(pdpt[i3]);
    if (!(pd[i2] & PTE_PRESENT)) return false;
    uint64_t *pt = ensure_next_table(pd, i2, 0);
    if (!pt) return false;
    pt[i1] = 0;
    cpu_invlpg(v);
    return true;
}

uint64_t vmm_get_pte_flags(uint64_t *pml4, uint64_t virt) {
    uint64_t v = ALIGN_DOWN(virt, PAGE_SIZE);
    size_t i4 = (v >> 39) & 0x1FF;
    size_t i3 = (v >> 30) & 0x1FF;
    size_t i2 = (v >> 21) & 0x1FF;
    size_t i1 = (v >> 12) & 0x1FF;

    if (!(pml4[i4] & PTE_PRESENT)) return 0;
    uint64_t *pdpt = pt_virt(pml4[i4]);
    if (!(pdpt[i3] & PTE_PRESENT)) return 0;
    if (pdpt[i3] & PTE_HUGE) return pdpt[i3] & (0xFFFULL | PTE_NX);
    uint64_t *pd = pt_virt(pdpt[i3]);
    if (!(pd[i2] & PTE_PRESENT)) return 0;
    if (pd[i2] & PTE_HUGE) return pd[i2] & (0xFFFULL | PTE_NX);
    uint64_t *pt = pt_virt(pd[i2]);
    return pt[i1] & (0xFFFULL | PTE_NX);
}

uint64_t vmm_virt_to_phys(uint64_t *pml4, uint64_t virt) {
    size_t i4 = (virt >> 39) & 0x1FF;
    size_t i3 = (virt >> 30) & 0x1FF;
    size_t i2 = (virt >> 21) & 0x1FF;
    size_t i1 = (virt >> 12) & 0x1FF;

    if (!(pml4[i4] & PTE_PRESENT)) return 0;
    uint64_t *pdpt = pt_virt(pml4[i4]);
    if (!(pdpt[i3] & PTE_PRESENT)) return 0;
    if (pdpt[i3] & PTE_HUGE) return (pdpt[i3] & 0x000FFFFFC0000000ULL) | (virt & 0x3FFFFFFFULL);
    uint64_t *pd = pt_virt(pdpt[i3]);
    if (!(pd[i2] & PTE_PRESENT)) return 0;
    if (pd[i2] & PTE_HUGE) return (pd[i2] & 0x000FFFFFFFE00000ULL) | (virt & 0x1FFFFFULL);
    uint64_t *pt = pt_virt(pd[i2]);
    if (!(pt[i1] & PTE_PRESENT)) return 0;
    return (pt[i1] & PTE_ADDR_MASK) | (virt & 0xFFFULL);
}

uint64_t vmm_map_mmio(uint64_t phys, uint64_t size) {
    if (size == 0) return 0;
    uint64_t off = phys & (PAGE_SIZE - 1);
    uint64_t p_start = ALIGN_DOWN(phys, PAGE_SIZE);
    uint64_t total = ALIGN_UP(size + off, PAGE_SIZE);

    uint64_t flags = irq_save();
    uint64_t v_base = g_mmio_cursor;
    g_mmio_cursor += total + PAGE_SIZE; /* 4 KiB guard page between MMIO mappings */
    irq_restore(flags);

    for (uint64_t delta = 0; delta < total; delta += PAGE_SIZE) {
        if (!vmm_map_page(g_kernel_pml4, v_base + delta, p_start + delta,
                          PTE_WRITABLE | PTE_PCD | PTE_PWT | PTE_NX)) {
            return 0;
        }
    }
    return v_base + off;
}

static void apply_range_flags(uint64_t vstart, uint64_t vend, uint64_t flags) {
    uint64_t s = ALIGN_DOWN(vstart, PAGE_SIZE);
    uint64_t e = ALIGN_UP(vend, PAGE_SIZE);
    for (uint64_t v = s; v < e; v += PAGE_SIZE) {
        uint64_t p = v - KERNEL_VIRT_BASE;
        vmm_map_page(g_kernel_pml4, v, p, flags);
    }
}

void vmm_apply_kernel_wx(void) {
    /* Strict W^X on kernel image:
     * .text   -> R + X (no W)
     * .rodata -> R + NX (no W, no X)
     * .data   -> R + W + NX (no X)
     * .bss    -> R + W + NX (no X)
     */
    apply_range_flags((uint64_t)__text_start,   (uint64_t)__text_end,   0);
    apply_range_flags((uint64_t)__rodata_start, (uint64_t)__rodata_end, PTE_NX);
    apply_range_flags((uint64_t)__data_start,   (uint64_t)__data_end,   PTE_WRITABLE | PTE_NX);
    apply_range_flags((uint64_t)__bss_start,    (uint64_t)__bss_end,    PTE_WRITABLE | PTE_NX);

    /* Reload CR3 to flush all TLB entries for huge-page splits */
    cpu_write_cr3(g_kernel_cr3);
}

bool vmm_check_kernel_wx(uint64_t *text_violations, uint64_t *data_exec_violations) {
    uint64_t tv = 0, dv = 0;
    bool nx = cpu_get_info()->nx_enabled;

    for (uint64_t v = (uint64_t)__text_start; v < (uint64_t)__text_end; v += PAGE_SIZE) {
        uint64_t f = vmm_get_pte_flags(g_kernel_pml4, v);
        if (!(f & PTE_PRESENT) || (f & PTE_WRITABLE)) tv++;
    }
    for (uint64_t v = (uint64_t)__data_start; v < (uint64_t)__bss_end; v += PAGE_SIZE) {
        uint64_t f = vmm_get_pte_flags(g_kernel_pml4, v);
        if (!(f & PTE_PRESENT) || (nx && !(f & PTE_NX))) dv++;
    }
    if (text_violations) *text_violations = tv;
    if (data_exec_violations) *data_exec_violations = dv;
    return (tv == 0 && dv == 0);
}

bool vmm_create_user_space(address_space_t *out) {
    uint64_t phys = pmm_alloc_frame();
    if (!phys) return false;
    uint64_t *pml4 = (uint64_t *)phys_to_virt(phys);
    memset(pml4, 0, PAGE_SIZE);

    /* Share upper-half kernel mappings (PML4[256..511]), isolate lower half [0..255] */
    for (size_t i = 256; i < 512; i++) {
        pml4[i] = g_kernel_pml4[i];
    }
    out->cr3_phys = phys;
    out->pml4_virt = pml4;
    return true;
}

static void free_pt_level(uint64_t *table, int level) {
    for (size_t i = 0; i < 512; i++) {
        uint64_t e = table[i];
        if (!(e & PTE_PRESENT)) continue;
        if (level == 1) {
            pmm_free_frame(e & PTE_ADDR_MASK);
        } else if (!(e & PTE_HUGE)) {
            uint64_t phys = e & PTE_ADDR_MASK;
            free_pt_level((uint64_t *)phys_to_virt(phys), level - 1);
            pmm_free_frame(phys);
        }
        table[i] = 0;
    }
}

void vmm_destroy_user_space(address_space_t *as) {
    if (!as || !as->pml4_virt || as->cr3_phys == g_kernel_cr3) return;
    /* Only free lower-half user entries [0..255] */
    for (size_t i = 0; i < 256; i++) {
        uint64_t e = as->pml4_virt[i];
        if (!(e & PTE_PRESENT)) continue;
        uint64_t phys = e & PTE_ADDR_MASK;
        free_pt_level((uint64_t *)phys_to_virt(phys), 3);
        pmm_free_frame(phys);
        as->pml4_virt[i] = 0;
    }
    pmm_free_frame(as->cr3_phys);
    as->cr3_phys = 0;
    as->pml4_virt = NULL;
}
