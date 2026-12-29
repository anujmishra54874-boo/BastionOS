#include <bastion/mm.h>
#include <bastion/string.h>

/* Support up to 1 GiB direct-mapped physical RAM (262,144 4 KiB frames = 32 KiB bitmap) */
#define PMM_MAX_PHYS   (1024ULL * 1024ULL * 1024ULL)
#define PMM_MAX_FRAMES (PMM_MAX_PHYS / PAGE_SIZE)
#define PMM_BITMAP_LEN (PMM_MAX_FRAMES / 8)

static uint8_t  g_bitmap[PMM_BITMAP_LEN];
static uint64_t g_total_frames = 0;
static uint64_t g_used_frames  = 0;
static uint64_t g_highest_phys = 0;
static uint64_t g_zeroed_on_free = 0;

static inline void bm_set(uint64_t frame) {
    g_bitmap[frame >> 3] |= (uint8_t)(1U << (frame & 7));
}
static inline void bm_clear(uint64_t frame) {
    g_bitmap[frame >> 3] &= (uint8_t)~(1U << (frame & 7));
}
static inline bool bm_test(uint64_t frame) {
    return (g_bitmap[frame >> 3] & (uint8_t)(1U << (frame & 7))) != 0;
}

static void pmm_mark_free_region(uint64_t phys, uint64_t len) {
    uint64_t start = ALIGN_UP(phys, PAGE_SIZE);
    uint64_t end   = ALIGN_DOWN(phys + len, PAGE_SIZE);
    if (end > PMM_MAX_PHYS) end = PMM_MAX_PHYS;
    if (end <= start) return;

    for (uint64_t addr = start; addr < end; addr += PAGE_SIZE) {
        uint64_t frame = addr >> PAGE_SHIFT;
        if (bm_test(frame)) {
            bm_clear(frame);
            if (g_used_frames > 0) g_used_frames--;
        }
    }
    if (end > g_highest_phys) g_highest_phys = end;
}

void pmm_reserve_region(uint64_t phys, uint64_t len) {
    if (len == 0) return;
    uint64_t start = ALIGN_DOWN(phys, PAGE_SIZE);
    uint64_t end   = ALIGN_UP(phys + len, PAGE_SIZE);
    if (end > PMM_MAX_PHYS) end = PMM_MAX_PHYS;
    for (uint64_t addr = start; addr < end; addr += PAGE_SIZE) {
        uint64_t frame = addr >> PAGE_SHIFT;
        if (!bm_test(frame)) {
            bm_set(frame);
            g_used_frames++;
        }
    }
}

void pmm_init(const mb2_info_t *mbi, uint64_t kernel_phys_start, uint64_t kernel_phys_end) {
    /* Start with all frames marked used (fail-closed) */
    memset(g_bitmap, 0xFF, sizeof(g_bitmap));
    g_total_frames = PMM_MAX_FRAMES;
    g_used_frames  = PMM_MAX_FRAMES;
    g_highest_phys = 0;

    if (mbi) {
        const uint8_t *ptr = (const uint8_t *)mbi + 8;
        const uint8_t *end = (const uint8_t *)mbi + mbi->total_size;
        while (ptr + sizeof(mb2_tag_t) <= end) {
            const mb2_tag_t *tag = (const mb2_tag_t *)ptr;
            if (tag->type == MB2_TAG_END) break;
            if (tag->type == MB2_TAG_MMAP) {
                const mb2_tag_mmap_t *mmap = (const mb2_tag_mmap_t *)tag;
                if (mmap->entry_size >= sizeof(mb2_mmap_entry_t)) {
                    const uint8_t *ep = (const uint8_t *)mmap->entries;
                    const uint8_t *eend = (const uint8_t *)mmap + mmap->size;
                    while (ep + mmap->entry_size <= eend) {
                        const mb2_mmap_entry_t *e = (const mb2_mmap_entry_t *)ep;
                        if (e->type == MB2_MMAP_AVAILABLE) {
                            pmm_mark_free_region(e->addr, e->len);
                        }
                        ep += mmap->entry_size;
                    }
                }
            }
            if (tag->size == 0) break;
            ptr += ALIGN_UP(tag->size, 8);
        }
    }

    /* Count actual RAM frames seen in highest available region */
    g_total_frames = g_highest_phys >> PAGE_SHIFT;
    /* Adjust used count to count only frames < g_total_frames */
    uint64_t used = 0;
    for (uint64_t f = 0; f < g_total_frames; f++) {
        if (bm_test(f)) used++;
    }
    g_used_frames = used;

    /* Reserve low 1 MiB (BIOS, IVT, BDA, VGA), kernel image, and Multiboot2 info */
    pmm_reserve_region(0, 0x100000ULL);
    pmm_reserve_region(kernel_phys_start, kernel_phys_end - kernel_phys_start);
    if (mbi) {
        uint64_t mbi_phys = virt_to_phys_direct(mbi);
        pmm_reserve_region(mbi_phys, mbi->total_size);
    }
}

uint64_t pmm_alloc_frame(void) {
    uint64_t flags = irq_save();
    for (uint64_t f = 256; f < g_total_frames; f++) {
        if (!bm_test(f)) {
            bm_set(f);
            g_used_frames++;
            irq_restore(flags);
            uint64_t phys = f << PAGE_SHIFT;
            memset(phys_to_virt(phys), 0, PAGE_SIZE);
            return phys;
        }
    }
    irq_restore(flags);
    return 0;
}

uint64_t pmm_alloc_frames_contig(size_t count) {
    if (count == 0) return 0;
    uint64_t flags = irq_save();
    size_t run = 0;
    uint64_t start = 0;
    for (uint64_t f = 256; f < g_total_frames; f++) {
        if (!bm_test(f)) {
            if (run == 0) start = f;
            run++;
            if (run == count) {
                for (size_t i = 0; i < count; i++) bm_set(start + i);
                g_used_frames += count;
                irq_restore(flags);
                uint64_t phys = start << PAGE_SHIFT;
                memset(phys_to_virt(phys), 0, count * PAGE_SIZE);
                return phys;
            }
        } else {
            run = 0;
        }
    }
    irq_restore(flags);
    return 0;
}

void pmm_free_frame(uint64_t phys) {
    if (!phys || (phys & (PAGE_SIZE - 1))) return;
    uint64_t f = phys >> PAGE_SHIFT;
    if (f < 256 || f >= g_total_frames) return;

    /* Zero page before returning to pool (prevents cross-process data leaks) */
    memset(phys_to_virt(phys), 0, PAGE_SIZE);

    uint64_t flags = irq_save();
    if (bm_test(f)) {
        bm_clear(f);
        if (g_used_frames > 0) g_used_frames--;
        g_zeroed_on_free++;
    }
    irq_restore(flags);
}

void pmm_free_frames_contig(uint64_t phys, size_t count) {
    for (size_t i = 0; i < count; i++) {
        pmm_free_frame(phys + (uint64_t)i * PAGE_SIZE);
    }
}

void pmm_get_stats(pmm_stats_t *out) {
    if (!out) return;
    out->total_frames = g_total_frames;
    out->used_frames  = g_used_frames;
    out->free_frames  = (g_total_frames >= g_used_frames) ? (g_total_frames - g_used_frames) : 0;
    out->total_bytes  = g_total_frames * PAGE_SIZE;
    out->free_bytes   = out->free_frames * PAGE_SIZE;
    out->highest_phys = g_highest_phys;
    out->zeroed_on_free = g_zeroed_on_free;
}
