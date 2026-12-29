; BastionOS Ring 3 ELF64 Test Binary: /bin/fault
; Deliberately executes privileged CLI in CPL=3 to prove hardware isolation.
; The kernel MUST catch #GP(13), log an audit event, kill only this task, and survive!
BITS 64
default rel

section .text
global _start
_start:
    mov rax, 1
    mov rdi, 1
    lea rsi, [warn_msg]
    mov rdx, warn_len
    syscall

    ; Trigger #GP fault in Ring 3
    cli

    ; Should never reach here
    mov rax, 0
    mov rdi, 42
    syscall
    jmp $

section .rodata
warn_msg: db "  [RING3] Executing forbidden 'cli' from CPL=3 to verify isolation...", 10
warn_len: equ $ - warn_msg
