; BastionOS x86_64 Multiboot2 Bootloader & Higher-Half Trampoline
; Physical load: 0x00200000 | Higher-half virtual base: 0xFFFFFFFF80000000
; Copyright (C) 2026 BastionOS Contributors (GPL-3.0)

%define KERNEL_VIRT_BASE 0xFFFFFFFF80000000
%define PHYS_MAP_BASE    0xFFFF800000000000
%define MB2_MAGIC        0xE85250D6
%define MB2_ARCH_I386    0

extern __boot_bss_start
extern __boot_bss_end
extern __bss_start
extern __bss_end
extern kernel_main

global _start
global early_kstack_top
global early_kstack_bottom

; -------------------------------------------------------------------------
; Multiboot2 Header (must be 8-byte aligned within first 32 KiB)
; -------------------------------------------------------------------------
section .multiboot2 align=8
mb2_start:
    dd MB2_MAGIC
    dd MB2_ARCH_I386
    dd mb2_end - mb2_start
    dd 0x100000000 - (MB2_MAGIC + MB2_ARCH_I386 + (mb2_end - mb2_start))

    ; Optional Framebuffer request tag (1024x768x32)
    align 8
    dw 5            ; MULTIBOOT_HEADER_TAG_FRAMEBUFFER
    dw 1            ; optional flag
    dd 20           ; tag size
    dd 1024         ; width
    dd 768          ; height
    dd 32           ; depth (bpp)
    dd 0            ; pad to 8-byte boundary

    ; End tag
    align 8
    dw 0
    dw 0
    dd 8
mb2_end:

; -------------------------------------------------------------------------
; Low physical .boot.data / .boot.rodata / .boot.bss
; -------------------------------------------------------------------------
section .boot.data align=8
mb_magic:    dd 0
mb_addr:     dd 0
boot_has_nx: dd 0

section .boot.rodata align=8
gdt64:
    dq 0x0000000000000000   ; 0x00: Null
    dq 0x00AF9A000000FFFF   ; 0x08: Kernel Code 64-bit (DPL=0, L=1, RX)
    dq 0x00CF92000000FFFF   ; 0x10: Kernel Data 64-bit (DPL=0, RW)
gdt64_end:

gdt64_ptr:
    dw gdt64_end - gdt64 - 1
    dq gdt64

section .boot.bss align=4096 nobits
align 4096
pml4_table:  resb 4096
pdpt_low:    resb 4096
pdpt_phys:   resb 4096
pdpt_high:   resb 4096
pd_phys:     resb 4096
pd_high:     resb 4096
boot_stack:  resb 16384
boot_stack_top:

; -------------------------------------------------------------------------
; 32-bit Protected Mode Entry (_start)
; -------------------------------------------------------------------------
section .boot.text align=16
BITS 32
_start:
    cli
    cld
    mov [mb_magic], eax
    mov [mb_addr], ebx
    mov esp, boot_stack_top
    mov dx, 0x3F8
    mov al, 'B'
    out dx, al

    ; Zero .boot.bss (safe because esp is at top, wait: preserve stack below!)
    ; Clear only page tables (pml4_table .. boot_stack)
    mov edi, pml4_table
    mov ecx, (boot_stack - pml4_table) / 4
    xor eax, eax
    rep stosd

    ; Verify CPUID support (toggle EFLAGS.ID bit 21)
    pushfd
    pop eax
    mov ecx, eax
    xor eax, (1 << 21)
    push eax
    popfd
    pushfd
    pop eax
    push ecx
    popfd
    cmp eax, ecx
    je .halt_no_lm

    ; Verify extended CPUID 0x80000001
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb .halt_no_lm

    mov eax, 0x80000001
    cpuid
    test edx, (1 << 29)     ; LM bit
    jz .halt_no_lm

    test edx, (1 << 20)     ; NX bit
    jz .no_nx
    mov dword [boot_has_nx], 1
.no_nx:

    ; Populate PML4 entries:
    ; [0]   -> pdpt_low  (temporary identity map 0..1 GiB)
    ; [256] -> pdpt_phys (direct map 0xFFFF800000000000..+1 GiB)
    ; [511] -> pdpt_high (higher-half kernel 0xFFFFFFFF80000000..+1 GiB)
    mov eax, pdpt_low
    or eax, 0x03
    mov [pml4_table + 0 * 8], eax

    mov eax, pdpt_phys
    or eax, 0x03
    mov [pml4_table + 256 * 8], eax

    mov eax, pdpt_high
    or eax, 0x03
    mov [pml4_table + 511 * 8], eax

    ; PDPT entries -> 1 GiB page directories
    mov eax, pd_high
    or eax, 0x03
    mov [pdpt_low + 0 * 8], eax
    mov [pdpt_high + 510 * 8], eax   ; 0xFFFFFFFF80000000 -> PDPT slot 510

    mov eax, pd_phys
    or eax, 0x03
    mov [pdpt_phys + 0 * 8], eax

    ; Fill pd_high and pd_phys with 512 x 2 MiB huge pages (0..1 GiB)
    mov ecx, 0
.fill_pd:
    mov eax, ecx
    shl eax, 21             ; * 2 MiB
    or eax, 0x83            ; Present | Writable | Huge (PS)
    mov [pd_high + ecx * 8], eax
    mov dword [pd_high + ecx * 8 + 4], 0

    mov [pd_phys + ecx * 8], eax
    cmp dword [boot_has_nx], 1
    jne .skip_nx_phys
    mov dword [pd_phys + ecx * 8 + 4], 0x80000000   ; NX bit (bit 63) for direct map
    jmp .next_pd
.skip_nx_phys:
    mov dword [pd_phys + ecx * 8 + 4], 0
.next_pd:
    inc ecx
    cmp ecx, 512
    jl .fill_pd

    ; Load CR3
    mov eax, pml4_table
    mov cr3, eax

    ; Enable PAE (CR4 bit 5)
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    ; Enable EFER.LME (bit 8) and EFER.NXE (bit 11 if supported)
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8)
    cmp dword [boot_has_nx], 1
    jne .no_nxe
    or eax, (1 << 11)
.no_nxe:
    wrmsr

    ; Enable CR0.PG (31), CR0.WP (16), CR0.PE (0)
    mov eax, cr0
    or eax, (1 << 31) | (1 << 16) | (1 << 0)
    mov cr0, eax

    ; Load 64-bit GDT and far jump into 64-bit mode
    lgdt [gdt64_ptr]
    jmp 0x08:long_mode_start

.halt_no_lm:
    ; Write 'NO LM' to VGA text buffer as last-resort diagnostic
    mov dword [0xB8000], 0x4F4F4F4E
    mov dword [0xB8004], 0x4F4C4F20
    mov word  [0xB8008], 0x4F4D
.hang32:
    cli
    hlt
    jmp .hang32

; -------------------------------------------------------------------------
; 64-bit Long Mode Trampoline (still executing in low identity map)
; -------------------------------------------------------------------------
BITS 64
long_mode_start:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    mov dx, 0x3F8
    mov al, 'L'
    out dx, al

    ; Fetch Multiboot2 args before dropping identity map
    mov edi, [mb_magic]
    mov esi, [mb_addr]

    ; Jump to higher-half virtual address space
    mov rax, higher_half_entry
    jmp rax

; -------------------------------------------------------------------------
; Higher-Half Kernel Entry (0xFFFFFFFF8020xxxx)
; -------------------------------------------------------------------------
section .text align=16
higher_half_entry:
    mov r12, rdi            ; Save magic
    mov r13, rsi            ; Save mbi physical pointer

    mov dx, 0x3F8
    mov al, 'H'
    out dx, al

    ; Zero higher-half .bss section
    mov rdi, __bss_start
    mov rcx, __bss_end
    sub rcx, rdi
    shr rcx, 3
    xor rax, rax
    rep stosq

    ; Switch to higher-half kernel stack (16-byte aligned)
    mov rsp, early_kstack_top
    xor rbp, rbp

    ; Remove temporary identity mapping PML4[0]
    mov rbx, PHYS_MAP_BASE
    mov eax, pml4_table
    mov qword [rbx + rax], 0
    mov rax, cr3
    mov cr3, rax

    ; Call kernel_main(mb2_magic, mb2_info_virt)
    mov rdi, r12
    mov rsi, r13
    test rsi, rsi
    jz .no_mbi
    add rsi, rbx            ; Convert mbi physical -> direct map virtual
.no_mbi:
    mov dx, 0x3F8
    mov al, 'K'
    out dx, al
    call kernel_main

.hang64:
    cli
    hlt
    jmp .hang64

; -------------------------------------------------------------------------
; Higher-half boot stack (32 KiB with guard page space below)
; -------------------------------------------------------------------------
section .bss align=4096 nobits
align 4096
early_kstack_guard:  resb 4096
early_kstack_bottom: resb 32768
early_kstack_top:
