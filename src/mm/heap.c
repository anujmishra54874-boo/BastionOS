#include <bastion/mm.h>
#include <bastion/string.h>

/* Hardened Kernel Heap:
 * - Magic header verification (detects metadata overwrite / corruption)
 * - Tail redzone guard pattern (detects heap buffer overflows)
 * - Double-free detection & poison-on-free (0xDE pattern defeats UAF)
 */
#define HEAP_MAGIC_USED 0xB5710A5E110CED01ULL
#define HEAP_MAGIC_FREE 0xB5710A5EF8EE0002ULL
#define HEAP_REDZONE    0xC0DEF00DC0DEF00DULL
#define HEAP_POISON     0xDE
#define HEAP_INIT_BYTES (8ULL * 1024ULL * 1024ULL)

typedef struct heap_blk {
    uint64_t magic;
    size_t   size;       /* Total payload+redzone bytes available in block */
    size_t   req_size;   /* Requested user bytes (for tail redzone verification) */
    bool     used;
    struct heap_blk *next;
} heap_blk_t;

static heap_blk_t *g_head = NULL;
static uint64_t g_heap_size = 0;
static uint64_t g_alloc_cnt = 0;
static uint64_t g_free_cnt  = 0;
static uint64_t g_corrupt_cnt = 0;
static uint64_t g_dblfree_cnt = 0;

static void write_redzone(heap_blk_t *b) {
    if (!b->used) return;
    uint8_t *tail = (uint8_t *)(b + 1) + b->req_size;
    uint64_t pat = HEAP_REDZONE;
    memcpy(tail, &pat, sizeof(pat));
}

static bool check_redzone(const heap_blk_t *b) {
    if (!b->used) return true;
    const uint8_t *tail = (const uint8_t *)(b + 1) + b->req_size;
    uint64_t pat = 0;
    memcpy(&pat, tail, sizeof(pat));
    return pat == HEAP_REDZONE;
}

static bool heap_grow(size_t min_bytes) {
    size_t grow = ALIGN_UP(MAX(min_bytes, (size_t)PAGE_SIZE * 256), PAGE_SIZE);
    if (g_heap_size + grow > KHEAP_MAX_SIZE) return false;

    uint64_t *pml4 = vmm_kernel_pml4();
    uint64_t vbase = KHEAP_VIRT_BASE + g_heap_size;
    for (size_t off = 0; off < grow; off += PAGE_SIZE) {
        uint64_t frame = pmm_alloc_frame();
        if (!frame) return false;
        if (!vmm_map_page(pml4, vbase + off, frame, PTE_WRITABLE | PTE_NX)) {
            pmm_free_frame(frame);
            return false;
        }
    }

    heap_blk_t *blk = (heap_blk_t *)vbase;
    blk->magic = HEAP_MAGIC_FREE;
    blk->size = grow - sizeof(heap_blk_t);
    blk->req_size = 0;
    blk->used = false;
    blk->next = NULL;

    if (!g_head) {
        g_head = blk;
    } else {
        heap_blk_t *cur = g_head;
        while (cur->next) cur = cur->next;
        cur->next = blk;
    }
    g_heap_size += grow;
    return true;
}

void heap_init(void) {
    g_head = NULL;
    g_heap_size = 0;
    heap_grow(HEAP_INIT_BYTES);
}

void *kmalloc(size_t size) {
    if (size == 0) return NULL;
    size_t need = ALIGN_UP(size + sizeof(uint64_t), 16); /* +8 redzone */

    uint64_t flags = irq_save();
    for (int attempt = 0; attempt < 2; attempt++) {
        heap_blk_t *cur = g_head;
        while (cur) {
            if (cur->magic != HEAP_MAGIC_USED && cur->magic != HEAP_MAGIC_FREE) {
                g_corrupt_cnt++;
                break;
            }
            if (!cur->used && cur->size >= need) {
                if (cur->size >= need + sizeof(heap_blk_t) + 32) {
                    heap_blk_t *split = (heap_blk_t *)((uint8_t *)(cur + 1) + need);
                    split->magic = HEAP_MAGIC_FREE;
                    split->size  = cur->size - need - sizeof(heap_blk_t);
                    split->req_size = 0;
                    split->used  = false;
                    split->next  = cur->next;
                    cur->size    = need;
                    cur->next    = split;
                }
                cur->magic    = HEAP_MAGIC_USED;
                cur->used     = true;
                cur->req_size = size;
                write_redzone(cur);
                g_alloc_cnt++;
                irq_restore(flags);
                return (void *)(cur + 1);
            }
            cur = cur->next;
        }
        if (attempt == 0 && !heap_grow(need + sizeof(heap_blk_t))) break;
    }
    irq_restore(flags);
    return NULL;
}

void *kzalloc(size_t size) {
    void *p = kmalloc(size);
    if (p) memset(p, 0, size);
    return p;
}

void *kmalloc_aligned(size_t size, size_t align) {
    if (align <= 16) return kmalloc(size);
    /* Page-aligned helper using PMM directly when align >= PAGE_SIZE */
    if (align == PAGE_SIZE) {
        size_t pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
        uint64_t phys = pmm_alloc_frames_contig(pages);
        return phys ? phys_to_virt(phys) : NULL;
    }
    return kmalloc(size);
}

void *krealloc(void *ptr, size_t new_size) {
    if (!ptr) return kmalloc(new_size);
    if (new_size == 0) { kfree(ptr); return NULL; }
    heap_blk_t *blk = ((heap_blk_t *)ptr) - 1;
    if (blk->magic != HEAP_MAGIC_USED || !blk->used) {
        g_corrupt_cnt++;
        return NULL;
    }
    if (blk->size >= ALIGN_UP(new_size + sizeof(uint64_t), 16)) {
        blk->req_size = new_size;
        write_redzone(blk);
        return ptr;
    }
    void *np = kmalloc(new_size);
    if (!np) return NULL;
    memcpy(np, ptr, MIN(blk->req_size, new_size));
    kfree(ptr);
    return np;
}

void kfree(void *ptr) {
    if (!ptr) return;
    uint64_t addr = (uint64_t)ptr;
    if (addr < KHEAP_VIRT_BASE || addr >= KHEAP_VIRT_BASE + g_heap_size) {
        g_corrupt_cnt++;
        return;
    }

    uint64_t flags = irq_save();
    heap_blk_t *blk = ((heap_blk_t *)ptr) - 1;
    if (blk->magic == HEAP_MAGIC_FREE || !blk->used) {
        g_dblfree_cnt++;
        irq_restore(flags);
        return;
    }
    if (blk->magic != HEAP_MAGIC_USED) {
        g_corrupt_cnt++;
        irq_restore(flags);
        return;
    }
    if (!check_redzone(blk)) {
        g_corrupt_cnt++;
    }

    memset(ptr, HEAP_POISON, blk->size);
    blk->used = false;
    blk->magic = HEAP_MAGIC_FREE;
    blk->req_size = 0;
    g_free_cnt++;

    /* Coalesce adjacent contiguous free blocks */
    heap_blk_t *cur = g_head;
    while (cur && cur->next) {
        uint8_t *end = (uint8_t *)(cur + 1) + cur->size;
        if (!cur->used && !cur->next->used && (uint64_t)end == (uint64_t)cur->next) {
            cur->size += sizeof(heap_blk_t) + cur->next->size;
            cur->next = cur->next->next;
        } else {
            cur = cur->next;
        }
    }
    irq_restore(flags);
}

bool heap_verify_integrity(uint64_t *bad_blocks) {
    uint64_t bad = 0;
    uint64_t flags = irq_save();
    heap_blk_t *cur = g_head;
    size_t guard = 0;
    while (cur && guard++ < 100000) {
        if (cur->magic != HEAP_MAGIC_USED && cur->magic != HEAP_MAGIC_FREE) {
            bad++;
            break;
        }
        if (cur->used && !check_redzone(cur)) bad++;
        cur = cur->next;
    }
    irq_restore(flags);
    if (bad_blocks) *bad_blocks = bad;
    return (bad == 0 && g_corrupt_cnt == 0);
}

void heap_get_stats(heap_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->heap_size = g_heap_size;
    out->alloc_count = g_alloc_cnt;
    out->free_count = g_free_cnt;
    out->corruption_detected = g_corrupt_cnt;
    out->double_free_blocked = g_dblfree_cnt;

    uint64_t flags = irq_save();
    heap_blk_t *cur = g_head;
    size_t guard = 0;
    while (cur && guard++ < 100000) {
        out->block_count++;
        if (cur->used) out->used_bytes += cur->size;
        else out->free_bytes += cur->size;
        cur = cur->next;
    }
    irq_restore(flags);
}
