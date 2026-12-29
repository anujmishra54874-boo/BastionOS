; BastionOS GDT & TSS reload stubs
BITS 64
section .text

global gdt_load
global tss_load

; void gdt_load(const gdt_ptr_t *ptr)
gdt_load:
    lgdt [rdi]
    mov ax, 0x10        ; GDT_KERNEL_DS
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax
    ; Far return to reload CS = 0x08 (GDT_KERNEL_CS)
    push 0x08
    lea rax, [rel .reload_cs]
    push rax
    retfq
.reload_cs:
    ret

; void tss_load(uint16_t sel)
tss_load:
    ltr di
    ret
