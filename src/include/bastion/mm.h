#ifndef BASTION_MM_H
#define BASTION_MM_H

#include <bastion/types.h>
#include <bastion/multiboot2.h>

/* Page table flags */
#define PTE_PRESENT  (1ULL << 0)
#define PTE_WRITABLE (1ULL << 1)
#define PTE_USER     (1ULL << 2)
#define PTE_PWT      (1ULL << 3)
#define PTE_PCD      (1ULL << 4)
#define PTE_ACCESSED (1ULL << 5)
#define PTE_DIRTY    (1ULL << 6)
#define PTE_HUGE     (1ULL << 7)
#define PTE_GLOBAL   (1ULL << 8)
#define PTE_NX       (1ULL << 63)

#define PTE_ADDR_MASK 0x000FFFFFFFFFF000ULL

/* Physical Memory Manager */
typedef struct {
    uint64_t total_frames;
    uint64_t used_frames;
    uint64_t free_frames;
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint64_t highest_phys;
    uint64_t zeroed_on_free;
} pmm_stats_t;

void     pmm_init(const mb2_info_t *mbi, uint64_t kernel_phys_start, uint64_t kernel_phys_end);
uint64_t pmm_alloc_frame(void);
uint64_t pmm_alloc_frames_contig(size_t count);
void     pmm_free_frame(uint64_t phys);
void     pmm_free_frames_contig(uint64_t phys, size_t count);
void     pmm_reserve_region(uint64_t phys, uint64_t len);
void     pmm_get_stats(pmm_stats_t *out);

/* Virtual Memory Manager */
typedef struct {
    uint64_t cr3_phys;
    uint64_t *pml4_virt;
} address_space_t;

void     vmm_init(void);
void     vmm_apply_kernel_wx(void);
bool     vmm_check_kernel_wx(uint64_t *text_violations, uint64_t *data_exec_violations);
uint64_t vmm_map_mmio(uint64_t phys, uint64_t size);
bool     vmm_map_page(uint64_t *pml4, uint64_t virt, uint64_t phys, uint64_t flags);
bool     vmm_unmap_page(uint64_t *pml4, uint64_t virt);
uint64_t vmm_virt_to_phys(uint64_t *pml4, uint64_t virt);
uint64_t vmm_get_pte_flags(uint64_t *pml4, uint64_t virt);
bool     vmm_create_user_space(address_space_t *out);
void     vmm_destroy_user_space(address_space_t *as);
uint64_t vmm_kernel_cr3(void);
uint64_t *vmm_kernel_pml4(void);

/* Hardened Kernel Heap */
typedef struct {
    uint64_t heap_size;
    uint64_t used_bytes;
    uint64_t free_bytes;
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t block_count;
    uint64_t corruption_detected;
    uint64_t double_free_blocked;
} heap_stats_t;

void  heap_init(void);
void *kmalloc(size_t size);
void *kzalloc(size_t size);
void *kmalloc_aligned(size_t size, size_t align);
void *krealloc(void *ptr, size_t new_size);
void  kfree(void *ptr);
bool  heap_verify_integrity(uint64_t *bad_blocks);
void  heap_get_stats(heap_stats_t *out);

/* Safe user<->kernel memory copies (SMAP-aware) */
int copy_from_user(void *kdst, uint64_t usrc, size_t len);
int copy_to_user(uint64_t udst, const void *ksrc, size_t len);
int strncpy_from_user(char *kdst, uint64_t usrc, size_t max_len);

#endif /* BASTION_MM_H */
