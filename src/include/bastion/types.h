#ifndef BASTION_TYPES_H
#define BASTION_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define BASTION_VERSION_STR "2.1.0"
#define BASTION_CODENAME    "Aegis AI"
#define BASTION_OS_NAME     "BastionOS"
#define BASTION_ARCH_STR    "x86_64"

/* Memory layout constants */
#define KERNEL_VIRT_BASE    0xFFFFFFFF80000000ULL
#define KERNEL_PHYS_BASE    0x0000000000200000ULL
#define PHYS_MAP_BASE       0xFFFF800000000000ULL
#define MMIO_VIRT_BASE      0xFFFF900000000000ULL
#define KHEAP_VIRT_BASE     0xFFFFA00000000000ULL
#define KHEAP_MAX_SIZE      (64ULL * 1024ULL * 1024ULL)

#define USER_SPACE_MIN      0x0000000000400000ULL
#define USER_SPACE_MAX      0x00007FFFFFFFFFFFULL
#define USER_STACK_TOP      0x0000000070000000ULL
#define USER_STACK_PAGES    4

#define PAGE_SIZE           4096ULL
#define PAGE_SHIFT          12
#define HUGE_PAGE_SIZE      (2ULL * 1024ULL * 1024ULL)

#define ALIGN_UP(x, a)      (((uint64_t)(x) + ((uint64_t)(a) - 1)) & ~((uint64_t)(a) - 1))
#define ALIGN_DOWN(x, a)    ((uint64_t)(x) & ~((uint64_t)(a) - 1))
#define MIN(a, b)           ((a) < (b) ? (a) : (b))
#define MAX(a, b)           ((a) > (b) ? (a) : (b))
#define ARRAY_LEN(a)        (sizeof(a) / sizeof((a)[0]))

#define PACKED              __attribute__((packed))
#define NORETURN            __attribute__((noreturn))
#define ALIGNED(n)          __attribute__((aligned(n)))

typedef int64_t  ssize_t;
typedef int64_t  off_t;
typedef int32_t  pid_t;
typedef uint32_t uid_t;
typedef uint32_t gid_t;

/* Common negative errno values */
#define EPERM        1
#define ENOENT       2
#define ESRCH        3
#define EIO          5
#define E2BIG        7
#define ENOEXEC      8
#define EBADF        9
#define EAGAIN      11
#define ENOMEM      12
#define EACCES      13
#define EFAULT      14
#define EEXIST      17
#define ENOTDIR     20
#define EISDIR      21
#define EINVAL      22
#define ENFILE      23
#define EMFILE      24
#define ENOSPC      28
#define EROFS       30
#define ENOSYS      38
#define ENOTEMPTY   39
#define ETIMEDOUT  110
#define ECONNREFUSED 111

/* Address conversion for first 1 GiB direct physical map */
static inline void *phys_to_virt(uint64_t phys) {
    return (void *)(phys + PHYS_MAP_BASE);
}

static inline uint64_t virt_to_phys_direct(const void *virt) {
    return (uint64_t)virt - PHYS_MAP_BASE;
}

static inline uint64_t kernel_virt_to_phys(const void *virt) {
    uint64_t v = (uint64_t)virt;
    if (v >= KERNEL_VIRT_BASE) return v - KERNEL_VIRT_BASE;
    if (v >= PHYS_MAP_BASE)    return v - PHYS_MAP_BASE;
    return v;
}

/* Endianness helpers */
static inline uint16_t htons(uint16_t x) { return __builtin_bswap16(x); }
static inline uint16_t ntohs(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t htonl(uint32_t x) { return __builtin_bswap32(x); }
static inline uint32_t ntohl(uint32_t x) { return __builtin_bswap32(x); }

/* Port I/O */
static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile ("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void outw(uint16_t port, uint16_t val) {
    __asm__ volatile ("outw %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint16_t inw(uint16_t port) {
    uint16_t ret;
    __asm__ volatile ("inw %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile ("outl %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint32_t inl(uint16_t port) {
    uint32_t ret;
    __asm__ volatile ("inl %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}
static inline void io_wait(void) {
    outb(0x80, 0);
}

/* Interrupt-safe critical section helpers */
static inline uint64_t irq_save(void) {
    uint64_t flags;
    __asm__ volatile ("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    return flags;
}
static inline void irq_restore(uint64_t flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile ("sti" : : : "memory");
    }
}
static inline void cpu_relax(void) {
    __asm__ volatile ("pause" : : : "memory");
}
static inline void cpu_hlt(void) {
    __asm__ volatile ("hlt" : : : "memory");
}
static inline void cli(void) { __asm__ volatile ("cli" : : : "memory"); }
static inline void sti(void) { __asm__ volatile ("sti" : : : "memory"); }

#endif /* BASTION_TYPES_H */
