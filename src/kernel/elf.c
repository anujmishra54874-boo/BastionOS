#include <bastion/kernel.h>
#include <bastion/mm.h>
#include <bastion/string.h>

#define PT_LOAD 1
#define PF_X    1
#define PF_W    2
#define PF_R    4

typedef struct PACKED {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} elf64_ehdr_t;

typedef struct PACKED {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} elf64_phdr_t;

bool elf64_load_into_space(const uint8_t *data, size_t len, address_space_t *as,
                           uint64_t *entry_out, char *err_buf, size_t err_cap) {
    if (!data || len < sizeof(elf64_ehdr_t)) {
        if (err_buf) strlcpy(err_buf, "ELF too small", err_cap);
        return false;
    }
    const elf64_ehdr_t *eh = (const elf64_ehdr_t *)data;
    if (eh->e_ident[0] != 0x7F || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L'  || eh->e_ident[3] != 'F') {
        if (err_buf) strlcpy(err_buf, "Bad ELF magic", err_cap);
        return false;
    }
    if (eh->e_ident[4] != 2 || eh->e_ident[5] != 1) {
        if (err_buf) strlcpy(err_buf, "Not 64-bit little-endian ELF", err_cap);
        return false;
    }
    if (eh->e_type != 2 || eh->e_machine != 0x3E) {
        if (err_buf) strlcpy(err_buf, "Not x86_64 ET_EXEC binary", err_cap);
        return false;
    }
    if (eh->e_entry < USER_SPACE_MIN || eh->e_entry > USER_SPACE_MAX) {
        if (err_buf) strlcpy(err_buf, "Entry point outside user space", err_cap);
        return false;
    }
    if (eh->e_phentsize < sizeof(elf64_phdr_t) ||
        eh->e_phoff + (uint64_t)eh->e_phnum * eh->e_phentsize > len) {
        if (err_buf) strlcpy(err_buf, "Invalid program header table", err_cap);
        return false;
    }

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const elf64_phdr_t *ph = (const elf64_phdr_t *)(data + eh->e_phoff + i * eh->e_phentsize);
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;

        /* Strict W^X enforcement on user ELF binaries */
        if ((ph->p_flags & PF_W) && (ph->p_flags & PF_X)) {
            if (err_buf) strlcpy(err_buf, "W^X violation: RWX segment rejected", err_cap);
            return false;
        }
        /* Strict bounds validation */
        if (ph->p_vaddr < USER_SPACE_MIN ||
            ph->p_vaddr + ph->p_memsz < ph->p_vaddr ||
            ph->p_vaddr + ph->p_memsz > USER_SPACE_MAX) {
            if (err_buf) strlcpy(err_buf, "PT_LOAD segment escapes user space", err_cap);
            return false;
        }
        if (ph->p_filesz > ph->p_memsz || ph->p_offset + ph->p_filesz > len) {
            if (err_buf) strlcpy(err_buf, "PT_LOAD file bounds invalid", err_cap);
            return false;
        }

        uint64_t pflags = PTE_USER;
        if (ph->p_flags & PF_W) pflags |= PTE_WRITABLE;
        if (!(ph->p_flags & PF_X)) pflags |= PTE_NX;

        uint64_t vstart = ALIGN_DOWN(ph->p_vaddr, PAGE_SIZE);
        uint64_t vend   = ALIGN_UP(ph->p_vaddr + ph->p_memsz, PAGE_SIZE);

        for (uint64_t v = vstart; v < vend; v += PAGE_SIZE) {
            uint64_t existing = vmm_virt_to_phys(as->pml4_virt, v);
            uint64_t pframe = existing ? ALIGN_DOWN(existing, PAGE_SIZE) : pmm_alloc_frame();
            if (!pframe) {
                if (err_buf) strlcpy(err_buf, "Out of memory mapping ELF", err_cap);
                return false;
            }
            if (!vmm_map_page(as->pml4_virt, v, pframe, pflags)) {
                if (!existing) pmm_free_frame(pframe);
                if (err_buf) strlcpy(err_buf, "Page table map failure", err_cap);
                return false;
            }
            /* Copy overlapping portion directly via direct-map kernel virtual pointer */
            uint64_t seg_file_start = ph->p_vaddr;
            uint64_t seg_file_end   = ph->p_vaddr + ph->p_filesz;
            uint64_t copy_s = MAX(v, seg_file_start);
            uint64_t copy_e = MIN(v + PAGE_SIZE, seg_file_end);
            if (copy_e > copy_s) {
                uint8_t *dst = (uint8_t *)phys_to_virt(pframe) + (copy_s - v);
                const uint8_t *src = data + ph->p_offset + (copy_s - seg_file_start);
                memcpy(dst, src, copy_e - copy_s);
            }
        }
    }

    *entry_out = eh->e_entry;
    return true;
}
