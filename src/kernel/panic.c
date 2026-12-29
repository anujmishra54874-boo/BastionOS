#include <bastion/kernel.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

NORETURN void kernel_panic(const char *reason, const interrupt_frame_t *frame) {
    cli();
    kprintf("\n\x1b[41;97m==================== BASTION OS KERNEL PANIC ====================\x1b[0m\n");
    kprintf("\x1b[91mREASON: %s\x1b[0m\n", reason ? reason : "Unknown fatal fault");

    if (frame) {
        kprintf("VEC=0x%02llx  ERR=0x%016llx  CR2=0x%016llx  CR3=0x%016llx\n",
                (unsigned long long)frame->vector,
                (unsigned long long)frame->error_code,
                (unsigned long long)cpu_read_cr2(),
                (unsigned long long)cpu_read_cr3());
        kprintf("RIP=0x%016llx  CS=0x%04llx  RFLAGS=0x%016llx  RSP=0x%016llx\n",
                (unsigned long long)frame->rip,
                (unsigned long long)frame->cs,
                (unsigned long long)frame->rflags,
                (unsigned long long)frame->rsp);
        kprintf("RAX=%016llx RBX=%016llx RCX=%016llx RDX=%016llx\n",
                (unsigned long long)frame->rax, (unsigned long long)frame->rbx,
                (unsigned long long)frame->rcx, (unsigned long long)frame->rdx);
        kprintf("RSI=%016llx RDI=%016llx RBP=%016llx R8 =%016llx\n",
                (unsigned long long)frame->rsi, (unsigned long long)frame->rdi,
                (unsigned long long)frame->rbp, (unsigned long long)frame->r8);
    }

    /* RBP stack unwind (bounded for safety) */
    kprintf("Stack trace:\n");
    uint64_t rbp = frame ? frame->rbp : 0;
    if (!frame) __asm__ volatile ("mov %%rbp, %0" : "=r"(rbp));
    for (int depth = 0; depth < 8 && rbp >= KERNEL_VIRT_BASE && (rbp & 7) == 0; depth++) {
        uint64_t *fp = (uint64_t *)rbp;
        uint64_t ret = fp[1];
        kprintf("  #%d  0x%016llx\n", depth, (unsigned long long)ret);
        uint64_t next = fp[0];
        if (next <= rbp) break;
        rbp = next;
    }

    kprintf("\x1b[91mSystem halted to prevent compromise or corruption.\x1b[0m\n");
    for (;;) cpu_hlt();
}
