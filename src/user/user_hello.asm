; BastionOS Ring 3 ELF64 Test Binary: /bin/hello
; Executes real x86_64 SYSCALL instructions from CPL=3 with isolated page tables.
BITS 64
default rel

section .text
global _start
_start:
    ; SYS_WRITE(1, msg, msg_len)
    mov rax, 1
    mov rdi, 1
    lea rsi, [msg]
    mov rdx, msg_len
    syscall

    ; SYS_UNAME(uname_buf, 64)
    mov rax, 7
    lea rdi, [uname_buf]
    mov rsi, 64
    syscall
    test rax, rax
    jle .after_uname

    mov rdx, rax
    dec rdx                 ; omit trailing NUL
    mov rax, 1
    mov rdi, 1
    lea rsi, [uname_buf]
    syscall

    mov rax, 1
    mov rdi, 1
    lea rsi, [nl]
    mov rdx, 1
    syscall

.after_uname:
    ; SYS_RAND(rand_buf, 16)
    mov rax, 9
    lea rdi, [rand_buf]
    mov rsi, 16
    syscall

    ; SYS_AUDIT_EVENT(audit_msg)
    mov rax, 12
    lea rdi, [audit_msg]
    syscall

    ; SYS_EXIT(0)
    mov rax, 0
    xor rdi, rdi
    syscall
    jmp $

section .rodata
msg:       db "  [RING3] Hello from isolated CPL=3 ELF64! Kernel uname: "
msg_len:   equ $ - msg
nl:        db 10
audit_msg: db "Ring3 /bin/hello executed SYSCALL + SYS_RAND cleanly", 0

section .bss
uname_buf: resb 64
rand_buf:  resb 16
