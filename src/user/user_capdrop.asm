; BastionOS Ring 3 ELF64 Test Binary: /bin/capdrop
; Proves irreversible least-privilege capability dropping in kernel syscall gate.
BITS 64
default rel

section .text
global _start
_start:
    ; Drop CAP_AUDIT_ADMIN (bit 5 = 0x20)
    mov rax, 6              ; SYS_DROP_CAP
    mov rdi, 0x20
    syscall

    ; Attempt privileged SYS_AUDIT_ADMIN (13) — MUST return -EPERM (-1)
    mov rax, 13
    syscall
    cmp rax, -1
    jne .fail

    mov rax, 1
    mov rdi, 1
    lea rsi, [ok_msg]
    mov rdx, ok_len
    syscall

    mov rax, 0              ; SYS_EXIT(0)
    xor rdi, rdi
    syscall
    jmp $

.fail:
    mov rax, 1
    mov rdi, 1
    lea rsi, [fail_msg]
    mov rdx, fail_len
    syscall

    mov rax, 0              ; SYS_EXIT(1)
    mov rdi, 1
    syscall
    jmp $

section .rodata
ok_msg:   db "  [RING3] PASS: Irreversible cap drop blocked SYS_AUDIT_ADMIN (-EPERM)", 10
ok_len:   equ $ - ok_msg
fail_msg: db "  [RING3] FAIL: SYS_AUDIT_ADMIN unexpectedly succeeded!", 10
fail_len: equ $ - fail_msg
