#ifndef BASTION_MULTIBOOT2_H
#define BASTION_MULTIBOOT2_H

#include <bastion/types.h>

#define MULTIBOOT2_BOOTLOADER_MAGIC 0x36D76289U

#define MB2_TAG_END          0
#define MB2_TAG_CMDLINE      1
#define MB2_TAG_BOOT_LOADER  2
#define MB2_TAG_MODULE       3
#define MB2_TAG_BASIC_MEM    4
#define MB2_TAG_MMAP         6
#define MB2_TAG_FRAMEBUFFER  8
#define MB2_TAG_ACPI_OLD    14
#define MB2_TAG_ACPI_NEW    15

#define MB2_MMAP_AVAILABLE        1
#define MB2_MMAP_RESERVED         2
#define MB2_MMAP_ACPI_RECLAIMABLE 3
#define MB2_MMAP_NVS              4
#define MB2_MMAP_BADRAM           5

typedef struct PACKED {
    uint32_t total_size;
    uint32_t reserved;
} mb2_info_t;

typedef struct PACKED {
    uint32_t type;
    uint32_t size;
} mb2_tag_t;

typedef struct PACKED {
    uint32_t type;
    uint32_t size;
    char     string[];
} mb2_tag_string_t;

typedef struct PACKED {
    uint64_t addr;
    uint64_t len;
    uint32_t type;
    uint32_t zero;
} mb2_mmap_entry_t;

typedef struct PACKED {
    uint32_t type;
    uint32_t size;
    uint32_t entry_size;
    uint32_t entry_version;
    mb2_mmap_entry_t entries[];
} mb2_tag_mmap_t;

typedef struct PACKED {
    uint32_t type;
    uint32_t size;
    uint64_t framebuffer_addr;
    uint32_t framebuffer_pitch;
    uint32_t framebuffer_width;
    uint32_t framebuffer_height;
    uint8_t  framebuffer_bpp;
    uint8_t  framebuffer_type;
    uint16_t reserved;
} mb2_tag_fb_t;

typedef struct PACKED {
    uint32_t type;
    uint32_t size;
    uint8_t  rsdp[];
} mb2_tag_acpi_t;

#endif /* BASTION_MULTIBOOT2_H */
