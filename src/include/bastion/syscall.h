#ifndef BASTION_SYSCALL_H
#define BASTION_SYSCALL_H

/* BastionOS x86_64 Syscall Numbers (SYSCALL/SYSRET & int 0x80) */
#define SYS_EXIT        0
#define SYS_WRITE       1
#define SYS_READ        2
#define SYS_GETPID      3
#define SYS_GETUID      4
#define SYS_GETCAPS     5
#define SYS_DROP_CAP    6
#define SYS_UNAME       7
#define SYS_TIME_MS     8
#define SYS_RAND        9
#define SYS_YIELD       10
#define SYS_SLEEP_MS    11
#define SYS_AUDIT_EVENT 12
#define SYS_AUDIT_ADMIN 13  /* Privileged: requires CAP_AUDIT_ADMIN */
#define SYS_FS_STAT     14

#define SYS_MAX         15

#endif /* BASTION_SYSCALL_H */
