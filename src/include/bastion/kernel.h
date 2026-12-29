#ifndef BASTION_KERNEL_H
#define BASTION_KERNEL_H

#include <bastion/types.h>
#include <bastion/arch.h>
#include <bastion/mm.h>

/* Logging (dmesg) */
typedef enum {
    LOG_DEBUG = 0,
    LOG_INFO  = 1,
    LOG_OK    = 2,
    LOG_WARN  = 3,
    LOG_ERROR = 4,
    LOG_SEC   = 5
} log_level_t;

void klog(log_level_t level, const char *subsys, const char *fmt, ...);
void klog_dump(void);
void klog_set_console_echo(bool enabled);

/* Panic */
NORETURN void kernel_panic(const char *reason, const interrupt_frame_t *frame);

/* Stack canary */
void stack_guard_init(uint64_t seed);

/* Scheduler & Tasks */
#define MAX_TASKS 32
#define TASK_KSTACK_SIZE 16384

typedef enum {
    TASK_UNUSED = 0,
    TASK_READY,
    TASK_RUNNING,
    TASK_SLEEPING,
    TASK_ZOMBIE
} task_state_t;

typedef struct {
    pid_t            pid;
    char             name[32];
    task_state_t     state;
    bool             is_user;
    uid_t            uid;
    gid_t            gid;
    uint64_t         caps;
    uint64_t         rsp;
    uint64_t         kstack_base;
    uint64_t         kstack_top;
    uint64_t         cr3;
    address_space_t  user_as;
    uint64_t         sleep_until_ms;
    uint64_t         cpu_ticks;
    int              exit_code;
    bool             faulted;
    uint64_t         fault_vec;
    uint64_t         fault_addr;
    /* User exec entry params */
    uint64_t         user_entry;
    uint64_t         user_rsp;
} task_t;

void    sched_init(void);
task_t *sched_current(void);
pid_t   sched_spawn_kernel(const char *name, void (*entry)(void));
pid_t   sched_spawn_user(const char *name, const uint8_t *elf_data, size_t elf_len,
                         uid_t uid, gid_t gid, uint64_t caps);
void    sched_tick(void);
void    sched_yield(void);
void    sched_sleep_ms(uint64_t ms);
NORETURN void sched_exit_current(int code);
NORETURN void sched_kill_fault(uint64_t vec, uint64_t fault_addr, const char *reason);
int     sched_kill_pid(pid_t pid);
int     sched_wait_pid(pid_t pid, int *exit_code_out, bool *faulted_out, uint32_t timeout_ms);
const task_t *sched_get_task(int idx);
void    sched_dump_ps(void);

/* ELF64 Loader */
bool elf64_load_into_space(const uint8_t *data, size_t len, address_space_t *as,
                           uint64_t *entry_out, char *err_buf, size_t err_cap);

/* Syscalls */
void syscall_init(void);
uint64_t syscall_dispatch(interrupt_frame_t *frame);

/* Kernel cmdline & self-tests */
const char *kernel_cmdline(void);
bool        kernel_selftest_all(bool verbose);
void        shell_main(bool autologin_secops);

#endif /* BASTION_KERNEL_H */
