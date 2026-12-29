; BastionOS Interrupt Service Routines, IRQ stubs & SYSCALL/SYSRET Entry
BITS 64
section .text

extern isr_handler
extern syscall_dispatch

global isr_stub_table
global isr_common_stub
global isr_syscall80
global syscall_entry

%macro ISR_NOERR 1
isr_stub_%1:
    push qword 0
    push qword %1
    jmp isr_common_stub
%endmacro

%macro ISR_ERR 1
isr_stub_%1:
    push qword %1
    jmp isr_common_stub
%endmacro

%macro IRQ_STUB 2
isr_stub_%1:
    push qword 0
    push qword %1
    jmp isr_common_stub
%endmacro

; CPU Exceptions 0..31
ISR_NOERR 0   ; #DE Divide Error
ISR_NOERR 1   ; #DB Debug
ISR_NOERR 2   ; NMI
ISR_NOERR 3   ; #BP Breakpoint
ISR_NOERR 4   ; #OF Overflow
ISR_NOERR 5   ; #BR Bound Range
ISR_NOERR 6   ; #UD Invalid Opcode
ISR_NOERR 7   ; #NM Device Not Available
ISR_ERR   8   ; #DF Double Fault
ISR_NOERR 9   ; Coprocessor Segment Overrun
ISR_ERR   10  ; #TS Invalid TSS
ISR_ERR   11  ; #NP Segment Not Present
ISR_ERR   12  ; #SS Stack-Segment Fault
ISR_ERR   13  ; #GP General Protection Fault
ISR_ERR   14  ; #PF Page Fault
ISR_NOERR 15  ; Reserved
ISR_NOERR 16  ; #MF x87 FP Exception
ISR_ERR   17  ; #AC Alignment Check
ISR_NOERR 18  ; #MC Machine Check
ISR_NOERR 19  ; #XM SIMD FP Exception
ISR_NOERR 20  ; #VE Virtualization Exception
ISR_ERR   21  ; #CP Control Protection Exception
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29  ; #VC VMM Communication
ISR_ERR   30  ; #SX Security Exception
ISR_NOERR 31

; Hardware IRQs 0..15 -> Vectors 32..47
IRQ_STUB 32, 0
IRQ_STUB 33, 1
IRQ_STUB 34, 2
IRQ_STUB 35, 3
IRQ_STUB 36, 4
IRQ_STUB 37, 5
IRQ_STUB 38, 6
IRQ_STUB 39, 7
IRQ_STUB 40, 8
IRQ_STUB 41, 9
IRQ_STUB 42, 10
IRQ_STUB 43, 11
IRQ_STUB 44, 12
IRQ_STUB 45, 13
IRQ_STUB 46, 14
IRQ_STUB 47, 15

; Software syscall int 0x80
isr_syscall80:
    push qword 0
    push qword 0x80
    jmp isr_common_stub

; Common interrupt dispatcher (matches interrupt_frame_t layout)
isr_common_stub:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    ; Check if interrupted CPL == 3 (CS at offset 144) -> swapgs
    test qword [rsp + 144], 3
    jz .from_kernel
    swapgs
.from_kernel:
    cld
    mov rdi, rsp
    call isr_handler

    ; Restore GS if returning to Ring 3
    test qword [rsp + 144], 3
    jz .to_kernel
    swapgs
.to_kernel:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16         ; Pop vector & error_code
    iretq

; -------------------------------------------------------------------------
; Fast x86_64 SYSCALL/SYSRET Entry (LSTAR)
; On entry: RIP -> RCX, RFLAGS -> R11, CS=0x08, SS=0x10, IF/TF/DF/AC cleared
; -------------------------------------------------------------------------
syscall_entry:
    swapgs
    mov [gs:8], rsp         ; Save user RSP
    mov rsp, [gs:0]         ; Load task kernel RSP (16-byte aligned)

    ; Construct interrupt_frame_t matching isr_common_stub
    push qword 0x1B         ; SS = GDT_USER_DS
    push qword [gs:8]       ; User RSP
    push r11                ; User RFLAGS
    push qword 0x23         ; CS = GDT_USER_CS
    push rcx                ; User RIP
    push qword 0            ; error_code
    push qword 0x80         ; vector = 0x80
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    cld
    mov rdi, rsp
    call syscall_dispatch
    mov [rsp + 112], rax    ; Store return value into saved rax slot

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16             ; Skip vector & error_code

    ; CVE-2012-0217 mitigation: return safely via IRETQ if RIP is non-canonical
    ; (syscall_dispatch also validates frame->rip < USER_SPACE_MAX)
    mov rcx, [rsp + 0]      ; User RIP
    mov r11, [rsp + 16]     ; User RFLAGS
    push rax
    mov rax, 0x00007FFFFFFFFFFF
    cmp rcx, rax
    pop rax
    ja .safe_iret

    ; Enforce IF=1 and clear IOPL/TF/DF/AC in R11
    and r11, 0x00000000003BCAFF
    or  r11, 0x0000000000000200

    mov rsp, [rsp + 24]     ; Restore user RSP (IF is still 0)
    swapgs
    o64 sysret

.safe_iret:
    swapgs
    iretq

section .rodata
align 8
isr_stub_table:
%assign i 0
%rep 48
    dq isr_stub_%+i
%assign i i+1
%endrep
