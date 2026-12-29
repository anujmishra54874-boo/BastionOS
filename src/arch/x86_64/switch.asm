; BastionOS Context Switch & Ring 3 IRETQ Transition
BITS 64
section .text

global context_switch
global enter_usermode
global task_user_trampoline

extern sched_enter_current_user

; void context_switch(uint64_t *old_rsp, uint64_t new_rsp)
context_switch:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov rsp, rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; void enter_usermode(uint64_t entry, uint64_t user_rsp, uint64_t rflags)
; Drops cleanly to Ring 3 (CPL=3) and zeroes all GPRs to prevent info leaks.
enter_usermode:
    cli
    mov ax, 0x1B        ; GDT_USER_DS (index 3 | RPL 3)
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    ; Prepare IRETQ frame on kernel stack
    push qword 0x1B     ; SS
    push rsi            ; User RSP
    push rdx            ; User RFLAGS (IF=1, IOPL=0)
    push qword 0x23     ; CS = GDT_USER_CS (index 4 | RPL 3)
    push rdi            ; User RIP

    ; Clear all general-purpose registers (anti-KASLR/kernel-pointer leak)
    xor rax, rax
    xor rbx, rbx
    xor rcx, rcx
    xor rdx, rdx
    xor rsi, rsi
    xor rdi, rdi
    xor rbp, rbp
    xor r8,  r8
    xor r9,  r9
    xor r10, r10
    xor r11, r11
    xor r12, r12
    xor r13, r13
    xor r14, r14
    xor r15, r15

    ; Note: sched_enter_current_user sets MSR_KERNEL_GS_BASE = &cpu_local
    ; and mov gs, 0x1B zeroes MSR_GS_BASE, so Ring 3 starts cleanly.
    iretq

task_user_trampoline:
    call sched_enter_current_user
.dead:
    cli
    hlt
    jmp .dead
