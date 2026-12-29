# BastionOS Security Model

## Defense-in-Depth Layers
1. **CPU Hardware Enforcement**: `CR0.WP`, `EFER.NXE`, `CR4.SMEP`, `CR4.SMAP`, `CR4.UMIP`.
2. **Memory Safety**:
   - Kernel `.text` is read-execute only; `.rodata` is read-only NX; `.data`/`.bss` are RW+NX.
   - PMM zeroes physical frames before handing them back to prevent cross-task data leakage.
   - Kernel heap adds magic headers, tail redzones, double-free detection, and `0xDE` poison-on-free.
   - GCC `-fstack-protector-strong` protects kernel stack frames with a CSPRNG-seeded canary.
3. **Process & Syscall Isolation**:
   - ELF64 loader rejects `PF_W | PF_X` (W^X violation) and segments outside `USER_SPACE_MIN..USER_SPACE_MAX`.
   - Each user process receives an isolated PML4 with a 4 KiB unmapped stack guard page.
   - `SYSCALL` verifies canonical user `RIP` before `SYSRET` (CVE-2012-0217 mitigation) and sanitizes `RFLAGS`.
   - `copy_from_user`/`copy_to_user` validate page presence, `PTE_USER`, writability, and toggle `stac`/`clac` when SMAP is active.
4. **Capabilities & RBAC**:
   - Operations are gated by fine-grained capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_FS_ADMIN`, `CAP_AUDIT_READ`, `CAP_AUDIT_ADMIN`, `CAP_IDS_ADMIN`, `CAP_EXEC_USER`, `CAP_CRYPTO_KEY`, `CAP_NET_SCAN`).
   - Capability drops via `SYS_DROP_CAP` are irreversible.
   - Accounts use salted PBKDF2-HMAC-SHA256, constant-time compare, dummy hash equalization, and 5-attempt lockout.
5. **Tamper-Evident Audit Chain**:
   - Every entry stores `SHA-256(prev_hash || seq || uptime || epoch || uid || type || message)`.
   - Modifying even 1 bit breaks `audit verify` immediately.
6. **Inline Network Security**:
   - All RX/TX frames pass through Sniffer → BastionIDS (8 signatures) → Firewall → Protocol stack.
