#include <bastion/kernel.h>
#include <bastion/syscall.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/sec.h>
#include <bastion/fs.h>
#include <bastion/crypto.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

cpu_local_t g_cpu_local ALIGNED(16);

void syscall_init(void) {
    g_cpu_local.kernel_rsp = 0;
    g_cpu_local.user_rsp = 0;

    /* Establish Ring 0 GS invariant */
    cpu_write_msr(MSR_GS_BASE, (uint64_t)&g_cpu_local);
    cpu_write_msr(MSR_KERNEL_GS_BASE, 0);

    if (cpu_get_info()->has_syscall) {
        /* Enable EFER.SCE (bit 0) */
        uint64_t efer = cpu_read_msr(MSR_EFER);
        efer |= 1ULL;
        cpu_write_msr(MSR_EFER, efer);

        /* STAR[47:32] = GDT_KERNEL_CS (0x08) -> SYSCALL CS=0x08, SS=0x10
         * STAR[63:48] = 0x10 -> SYSRET SS=(0x10+8)|3=0x1B, CS=(0x10+16)|3=0x23
         */
        uint64_t star = ((uint64_t)0x0010ULL << 48) | ((uint64_t)0x0008ULL << 32);
        cpu_write_msr(MSR_STAR, star);
        cpu_write_msr(MSR_LSTAR, (uint64_t)syscall_entry);
        /* Clear IF(0x200), TF(0x100), DF(0x400), IOPL(0x3000), AC(0x40000) */
        cpu_write_msr(MSR_SFMASK, 0x43700ULL);
    }
}

/* x86_64 Syscall ABI:
 * num = rax, arg1 = rdi, arg2 = rsi, arg3 = rdx, arg4 = r10, arg5 = r8, arg6 = r9
 */
uint64_t syscall_dispatch(interrupt_frame_t *frame) {
    task_t *cur = sched_current();
    uint64_t num = frame->rax;
    uint64_t a1  = frame->rdi;
    uint64_t a2  = frame->rsi;
    uint64_t a3  = frame->rdx;

    /* Sanitize return state (defense-in-depth against CVE-2012-0217 & AC/DF smuggling) */
    if ((frame->cs & 3) == 3) {
        if (frame->rip > USER_SPACE_MAX) {
            sched_kill_fault(13, frame->rip, "Non-canonical syscall return RIP");
        }
        frame->rflags = (frame->rflags & ~0x43500ULL) | 0x200ULL;
    }

    switch (num) {
        case SYS_EXIT:
            sched_exit_current((int)a1);

        case SYS_WRITE: {
            /* Only allow fd 1 (stdout) and fd 2 (stderr) for now */
            if (a1 != 1 && a1 != 2) return (uint64_t)-EBADF;
            size_t len = (size_t)a3;
            if (len > 4096) len = 4096;
            char kbuf[512];
            size_t written = 0;
            while (written < len) {
                size_t chunk = MIN(len - written, sizeof(kbuf));
                if (copy_from_user(kbuf, a2 + written, chunk) != 0) {
                    return (uint64_t)-EFAULT;
                }
                console_write(kbuf, chunk);
                written += chunk;
            }
            return (uint64_t)written;
        }

        case SYS_GETPID:
            return (uint64_t)cur->pid;

        case SYS_GETUID:
            return (uint64_t)cur->uid;

        case SYS_GETCAPS:
            return cur->caps;

        case SYS_DROP_CAP:
            /* Irreversible least-privilege drop */
            cur->caps &= ~a1;
            audit_log(AUDIT_INFO, cur->uid, "pid=%d dropped caps mask 0x%llx",
                      cur->pid, (unsigned long long)a1);
            return cur->caps;

        case SYS_UNAME: {
            char info[64];
            snprintf(info, sizeof(info), "BastionOS %s %s (%s)",
                     BASTION_VERSION_STR, BASTION_ARCH_STR, BASTION_CODENAME);
            size_t n = strlen(info) + 1;
            if (a2 < n) n = (size_t)a2;
            if (copy_to_user(a1, info, n) != 0) return (uint64_t)-EFAULT;
            return (uint64_t)n;
        }

        case SYS_TIME_MS:
            return pit_uptime_ms();

        case SYS_RAND: {
            size_t len = (size_t)a2;
            if (len > 256) len = 256;
            uint8_t rbuf[256];
            csprng_bytes(rbuf, len);
            int rc = copy_to_user(a1, rbuf, len);
            secure_zero(rbuf, sizeof(rbuf));
            if (rc != 0) return (uint64_t)-EFAULT;
            return (uint64_t)len;
        }

        case SYS_YIELD:
            sched_yield();
            return 0;

        case SYS_SLEEP_MS:
            sched_sleep_ms(MIN(a1, 10000ULL));
            return 0;

        case SYS_AUDIT_EVENT: {
            char msg[96];
            if (strncpy_from_user(msg, a1, sizeof(msg)) < 0) return (uint64_t)-EFAULT;
            audit_log(AUDIT_INFO, cur->uid, "user[pid=%d]: %s", cur->pid, msg);
            return 0;
        }

        case SYS_AUDIT_ADMIN: {
            /* Privileged syscall requiring CAP_AUDIT_ADMIN */
            if (!(cur->caps & CAP_AUDIT_ADMIN)) {
                audit_log(AUDIT_SYSCALL_DENY, cur->uid,
                          "pid=%d denied SYS_AUDIT_ADMIN (missing CAP_AUDIT_ADMIN)", cur->pid);
                return (uint64_t)-EPERM;
            }
            return audit_count();
        }

        case SYS_FS_STAT: {
            char path[VFS_PATH_MAX];
            if (strncpy_from_user(path, a1, sizeof(path)) < 0) return (uint64_t)-EFAULT;
            vfs_stat_t st;
            int rc = vfs_stat(path, &st);
            if (rc != 0) return (uint64_t)rc;
            if (copy_to_user(a2, &st, sizeof(st)) != 0) return (uint64_t)-EFAULT;
            return 0;
        }

        default:
            audit_log(AUDIT_SYSCALL_DENY, cur->uid,
                      "pid=%d invalid syscall #%llu", cur->pid, (unsigned long long)num);
            return (uint64_t)-ENOSYS;
    }
}
