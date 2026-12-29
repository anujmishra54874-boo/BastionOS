#include <bastion/mm.h>
#include <bastion/arch.h>
#include <bastion/string.h>

static bool user_range_valid(uint64_t addr, size_t len, bool write) {
    if (len == 0) return true;
    if (addr < USER_SPACE_MIN || addr > USER_SPACE_MAX) return false;
    if (addr + len < addr) return false; /* overflow */
    if (addr + len - 1 > USER_SPACE_MAX) return false;

    uint64_t *pml4 = (uint64_t *)phys_to_virt(cpu_read_cr3() & PTE_ADDR_MASK);
    uint64_t start = ALIGN_DOWN(addr, PAGE_SIZE);
    uint64_t end   = ALIGN_UP(addr + len, PAGE_SIZE);
    for (uint64_t v = start; v < end; v += PAGE_SIZE) {
        uint64_t f = vmm_get_pte_flags(pml4, v);
        if (!(f & PTE_PRESENT) || !(f & PTE_USER)) return false;
        if (write && !(f & PTE_WRITABLE)) return false;
    }
    return true;
}

int copy_from_user(void *kdst, uint64_t usrc, size_t len) {
    if (!user_range_valid(usrc, len, false)) return -EFAULT;
    cpu_stac();
    memcpy(kdst, (const void *)usrc, len);
    cpu_clac();
    return 0;
}

int copy_to_user(uint64_t udst, const void *ksrc, size_t len) {
    if (!user_range_valid(udst, len, true)) return -EFAULT;
    cpu_stac();
    memcpy((void *)udst, ksrc, len);
    cpu_clac();
    return 0;
}

int strncpy_from_user(char *kdst, uint64_t usrc, size_t max_len) {
    if (max_len == 0) return -EINVAL;
    for (size_t i = 0; i < max_len; i++) {
        if (!user_range_valid(usrc + i, 1, false)) return -EFAULT;
        cpu_stac();
        char c = *(const char *)(usrc + i);
        cpu_clac();
        kdst[i] = c;
        if (c == '\0') return (int)i;
    }
    kdst[max_len - 1] = '\0';
    return (int)(max_len - 1);
}
