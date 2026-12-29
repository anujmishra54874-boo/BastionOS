#include <bastion/kernel.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/sec.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

extern void task_user_trampoline(void);
extern cpu_local_t g_cpu_local;

static task_t g_tasks[MAX_TASKS];
static int g_cur_idx = 0;
static pid_t g_next_pid = 1;
static bool g_ready = false;
static uint64_t g_quantum_ticks = 0;

void sched_init(void) {
    memset(g_tasks, 0, sizeof(g_tasks));
    /* Task 0 represents the bootstrap kernel/shell thread */
    task_t *t = &g_tasks[0];
    t->pid = g_next_pid++;
    strlcpy(t->name, "bastion-init", sizeof(t->name));
    t->state = TASK_RUNNING;
    t->is_user = false;
    t->uid = 0;
    t->gid = 0;
    t->caps = CAP_ALL;
    t->cr3 = vmm_kernel_cr3();
    extern char early_kstack_top[];
    t->kstack_top = (uint64_t)early_kstack_top;
    tss_set_rsp0(t->kstack_top);
    g_cpu_local.kernel_rsp = t->kstack_top;
    g_cur_idx = 0;
    g_ready = true;
}

task_t *sched_current(void) {
    return &g_tasks[g_cur_idx];
}

static int alloc_task_slot(void) {
    for (int i = 1; i < MAX_TASKS; i++) {
        if (g_tasks[i].state == TASK_UNUSED) return i;
    }
    return -1;
}

static void kernel_task_exit_wrapper(void) {
    sched_exit_current(0);
}

pid_t sched_spawn_kernel(const char *name, void (*entry)(void)) {
    uint64_t flags = irq_save();
    int slot = alloc_task_slot();
    if (slot < 0) {
        irq_restore(flags);
        return -EAGAIN;
    }
    uint8_t *kstack = (uint8_t *)kmalloc_aligned(TASK_KSTACK_SIZE, PAGE_SIZE);
    if (!kstack) {
        irq_restore(flags);
        return -ENOMEM;
    }

    task_t *t = &g_tasks[slot];
    memset(t, 0, sizeof(*t));
    t->pid = g_next_pid++;
    strlcpy(t->name, name ? name : "kthread", sizeof(t->name));
    t->state = TASK_READY;
    t->is_user = false;
    t->uid = 0;
    t->caps = CAP_ALL;
    t->cr3 = vmm_kernel_cr3();
    t->kstack_base = (uint64_t)kstack;
    t->kstack_top = (uint64_t)(kstack + TASK_KSTACK_SIZE);

    uint64_t *sp = (uint64_t *)t->kstack_top;
    *--sp = (uint64_t)kernel_task_exit_wrapper;
    *--sp = (uint64_t)entry;
    /* Saved callee-saved regs popped by context_switch */
    *--sp = 0; /* rbx */
    *--sp = 0; /* rbp */
    *--sp = 0; /* r12 */
    *--sp = 0; /* r13 */
    *--sp = 0; /* r14 */
    *--sp = 0; /* r15 */
    t->rsp = (uint64_t)sp;

    pid_t pid = t->pid;
    irq_restore(flags);
    return pid;
}

void sched_enter_current_user(void) {
    cli();
    task_t *t = sched_current();
    tss_set_rsp0(t->kstack_top);
    g_cpu_local.kernel_rsp = t->kstack_top;
    g_cpu_local.user_rsp = t->user_rsp;
    cpu_write_msr(MSR_KERNEL_GS_BASE, (uint64_t)&g_cpu_local);
    cpu_write_cr3(t->cr3);
    /* enter_usermode sets DS/ES/FS/GS=0x1B (clearing GS_BASE to 0), zeroes GPRs, IRETs to Ring 3 */
    enter_usermode(t->user_entry, t->user_rsp, 0x202ULL);
}

pid_t sched_spawn_user(const char *name, const uint8_t *elf_data, size_t elf_len,
                       uid_t uid, gid_t gid, uint64_t caps) {
    uint64_t flags = irq_save();
    int slot = alloc_task_slot();
    if (slot < 0) {
        irq_restore(flags);
        return -EAGAIN;
    }

    task_t *t = &g_tasks[slot];
    memset(t, 0, sizeof(*t));

    if (!vmm_create_user_space(&t->user_as)) {
        irq_restore(flags);
        return -ENOMEM;
    }

    char err[64];
    uint64_t entry = 0;
    if (!elf64_load_into_space(elf_data, elf_len, &t->user_as, &entry, err, sizeof(err))) {
        vmm_destroy_user_space(&t->user_as);
        klog(LOG_ERROR, "elf", "Rejected %s (len=%zu): %s", name ? name : "?", elf_len, err);
        audit_log(AUDIT_SYSCALL_DENY, uid, "ELF rejected: %s", err);
        irq_restore(flags);
        return -ENOEXEC;
    }

    /* Map user stack (16 KiB RW+NX) with an unmapped guard page directly below */
    uint64_t stack_bottom = USER_STACK_TOP - (USER_STACK_PAGES * PAGE_SIZE);
    for (int i = 0; i < USER_STACK_PAGES; i++) {
        uint64_t frame = pmm_alloc_frame();
        if (!frame || !vmm_map_page(t->user_as.pml4_virt, stack_bottom + (uint64_t)i * PAGE_SIZE,
                                    frame, PTE_USER | PTE_WRITABLE | PTE_NX)) {
            if (frame) pmm_free_frame(frame);
            vmm_destroy_user_space(&t->user_as);
            irq_restore(flags);
            return -ENOMEM;
        }
    }

    uint8_t *kstack = (uint8_t *)kmalloc_aligned(TASK_KSTACK_SIZE, PAGE_SIZE);
    if (!kstack) {
        vmm_destroy_user_space(&t->user_as);
        irq_restore(flags);
        return -ENOMEM;
    }

    t->pid = g_next_pid++;
    strlcpy(t->name, name ? name : "user", sizeof(t->name));
    t->state = TASK_READY;
    t->is_user = true;
    t->uid = uid;
    t->gid = gid;
    t->caps = caps;
    t->cr3 = t->user_as.cr3_phys;
    t->user_entry = entry;
    t->user_rsp = USER_STACK_TOP - 16; /* 16-byte aligned */
    t->kstack_base = (uint64_t)kstack;
    t->kstack_top = (uint64_t)(kstack + TASK_KSTACK_SIZE);

    uint64_t *sp = (uint64_t *)t->kstack_top;
    *--sp = 0; /* dummy return addr */
    *--sp = (uint64_t)task_user_trampoline;
    *--sp = 0; /* rbx */
    *--sp = 0; /* rbp */
    *--sp = 0; /* r12 */
    *--sp = 0; /* r13 */
    *--sp = 0; /* r14 */
    *--sp = 0; /* r15 */
    t->rsp = (uint64_t)sp;

    pid_t pid = t->pid;
    irq_restore(flags);
    return pid;
}

static void switch_to_idx(int next) {
    if (next == g_cur_idx) return;
    int prev = g_cur_idx;
    if (g_tasks[prev].state == TASK_RUNNING) {
        g_tasks[prev].state = TASK_READY;
    }
    g_tasks[next].state = TASK_RUNNING;
    g_cur_idx = next;
    g_quantum_ticks = 0;

    /* Maintain Ring 0 GS invariant across task switches */
    tss_set_rsp0(g_tasks[next].kstack_top);
    g_cpu_local.kernel_rsp = g_tasks[next].kstack_top;
    cpu_write_msr(MSR_GS_BASE, (uint64_t)&g_cpu_local);
    cpu_write_msr(MSR_KERNEL_GS_BASE, 0);

    if (g_tasks[next].cr3 != g_tasks[prev].cr3) {
        cpu_write_cr3(g_tasks[next].cr3);
    }
    context_switch(&g_tasks[prev].rsp, g_tasks[next].rsp);
}

static int pick_next_ready(void) {
    for (int off = 1; off <= MAX_TASKS; off++) {
        int idx = (g_cur_idx + off) % MAX_TASKS;
        if (g_tasks[idx].state == TASK_READY) return idx;
    }
    return -1;
}

void sched_tick(void) {
    if (!g_ready) return;
    uint64_t now = pit_uptime_ms();
    g_tasks[g_cur_idx].cpu_ticks++;
    g_quantum_ticks++;

    for (int i = 0; i < MAX_TASKS; i++) {
        if (g_tasks[i].state == TASK_SLEEPING && now >= g_tasks[i].sleep_until_ms) {
            g_tasks[i].state = TASK_READY;
        }
    }

    /* Preempt long-running Ring 3 tasks smoothly after 10 ticks */
    if (g_tasks[g_cur_idx].is_user && g_quantum_ticks >= 10) {
        int next = pick_next_ready();
        if (next >= 0) switch_to_idx(next);
    }
}

void sched_yield(void) {
    if (!g_ready) return;
    uint64_t flags = irq_save();
    int next = pick_next_ready();
    if (next >= 0) switch_to_idx(next);
    irq_restore(flags);
}

void sched_sleep_ms(uint64_t ms) {
    if (!g_ready || g_cur_idx == 0) {
        pit_sleep_ms(ms);
        return;
    }
    uint64_t flags = irq_save();
    g_tasks[g_cur_idx].sleep_until_ms = pit_uptime_ms() + ms;
    g_tasks[g_cur_idx].state = TASK_SLEEPING;
    int next = pick_next_ready();
    if (next >= 0) switch_to_idx(next);
    irq_restore(flags);
}

NORETURN void sched_exit_current(int code) {
    cli();
    task_t *t = &g_tasks[g_cur_idx];
    t->exit_code = code;
    t->state = TASK_ZOMBIE;
    int next = pick_next_ready();
    if (next < 0) next = 0;
    /* Ensure task 0 can run again */
    if (g_tasks[0].state == TASK_SLEEPING) g_tasks[0].state = TASK_READY;
    switch_to_idx(next);
    for (;;) cpu_hlt();
}

NORETURN void sched_kill_fault(uint64_t vec, uint64_t fault_addr, const char *reason) {
    cli();
    task_t *t = &g_tasks[g_cur_idx];
    t->faulted = true;
    t->fault_vec = vec;
    t->fault_addr = fault_addr;
    t->exit_code = -(int)(128 + vec);
    t->state = TASK_ZOMBIE;

    /* Ensure Ring 0 GS invariant before logging/switching */
    cpu_write_msr(MSR_GS_BASE, (uint64_t)&g_cpu_local);
    cpu_write_msr(MSR_KERNEL_GS_BASE, 0);
    cpu_write_cr3(vmm_kernel_cr3());

    audit_log(AUDIT_USER_FAULT, t->uid,
              "Ring3 fault killed pid=%d (%s) vec=%llu addr=0x%llx",
              t->pid, reason ? reason : "fault",
              (unsigned long long)vec, (unsigned long long)fault_addr);

    int next = pick_next_ready();
    if (next < 0) next = 0;
    switch_to_idx(next);
    for (;;) cpu_hlt();
}

static void reap_task(int idx) {
    task_t *t = &g_tasks[idx];
    if (t->is_user && t->user_as.cr3_phys) {
        vmm_destroy_user_space(&t->user_as);
    }
    if (t->kstack_base) {
        pmm_free_frames_contig(virt_to_phys_direct((void *)t->kstack_base),
                               TASK_KSTACK_SIZE / PAGE_SIZE);
        t->kstack_base = 0;
    }
    memset(t, 0, sizeof(*t));
    t->state = TASK_UNUSED;
}

int sched_kill_pid(pid_t pid) {
    if (pid <= 1) return -EPERM;
    uint64_t flags = irq_save();
    for (int i = 1; i < MAX_TASKS; i++) {
        if (g_tasks[i].state != TASK_UNUSED && g_tasks[i].pid == pid) {
            g_tasks[i].state = TASK_ZOMBIE;
            g_tasks[i].exit_code = -9;
            reap_task(i);
            irq_restore(flags);
            return 0;
        }
    }
    irq_restore(flags);
    return -ESRCH;
}

int sched_wait_pid(pid_t pid, int *exit_code_out, bool *faulted_out, uint32_t timeout_ms) {
    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    for (;;) {
        uint64_t flags = irq_save();
        int found = -1;
        for (int i = 1; i < MAX_TASKS; i++) {
            if (g_tasks[i].state != TASK_UNUSED && g_tasks[i].pid == pid) {
                found = i;
                break;
            }
        }
        if (found < 0) {
            irq_restore(flags);
            return -ESRCH;
        }
        if (g_tasks[found].state == TASK_ZOMBIE) {
            if (exit_code_out) *exit_code_out = g_tasks[found].exit_code;
            if (faulted_out) *faulted_out = g_tasks[found].faulted;
            reap_task(found);
            irq_restore(flags);
            return 0;
        }
        irq_restore(flags);

        if (pit_uptime_ms() >= deadline) {
            sched_kill_pid(pid);
            return -ETIMEDOUT;
        }
        sched_yield();
        pit_sleep_ms(1);
    }
}

const task_t *sched_get_task(int idx) {
    if (idx < 0 || idx >= MAX_TASKS) return NULL;
    return &g_tasks[idx];
}

void sched_dump_ps(void) {
    static const char *st_names[] = { "UNUSED", "READY", "RUN", "SLEEP", "ZOMBIE" };
    kprintf("\x1b[36m%-5s %-18s %-6s %-6s %-5s %-10s %s\x1b[0m\n",
            "PID", "NAME", "RING", "STATE", "UID", "TICKS", "CAPS");
    for (int i = 0; i < MAX_TASKS; i++) {
        const task_t *t = &g_tasks[i];
        if (t->state == TASK_UNUSED) continue;
        kprintf("%-5d %-18s %-6s %-6s %-5u %-10llu 0x%llx\n",
                t->pid, t->name, t->is_user ? "CPL3" : "CPL0",
                st_names[t->state], t->uid,
                (unsigned long long)t->cpu_ticks,
                (unsigned long long)t->caps);
    }
}
