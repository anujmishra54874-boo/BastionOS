# Security Policy

## Scope
BastionOS is an active open-source educational and research operating system written from scratch in C11 and NASM.

## Reporting a Vulnerability
If you discover a kernel bug, memory corruption issue, Ring 3 sandbox escape, cryptographic flaw, or network parser crash:
1. **Please do not open a public issue** containing an unpatched exploit.
2. Report privately via GitHub Security Advisories on this repository.
3. Include the affected file/function, commit SHA, minimal reproduction steps (QEMU command + input), and expected vs actual behavior.

## Security Design Principles
- Strict W^X enforcement across kernel sections and user ELF64 binaries
- Fail-closed packet parsing and bounds checks before dereferencing wire headers
- Constant-time comparisons (`ct_memcmp`) for secrets, passwords, and AEAD tags
- Zero-on-free physical frames and poison-on-free heap blocks
- Explicit capability checks (`CAP_*`) logged to a SHA-256 hash-chained audit log
