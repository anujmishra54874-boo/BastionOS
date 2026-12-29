# Contributing to BastionOS

Thank you for helping build a clean, open-source, from-scratch cybersecurity operating system!

## Development Workflow
1. Fork this repository and create a topic branch (`git checkout -b feat/your-feature`).
2. Keep code freestanding C11 (`-std=gnu11 -ffreestanding -mno-red-zone -mno-sse`) or NASM x86_64 assembly.
3. Never copy Linux kernel code — BastionOS must remain 100% original GPL-3.0 code.
4. Build and run the full QEMU verification suite before opening a PR:
   ```bash
   make clean && make all
   make test
   ```
5. Every pull request automatically runs GitHub Actions CI (`ci.yml`) which builds the ISO, runs all end-to-end QEMU tests, verifies Ring 3 isolation, crypto vectors, networking, and captures a real framebuffer screenshot.

## Code Quality Rules
- Check every packet/user pointer length before dereferencing.
- Never disable `-fstack-protector-strong`, W^X, or SMEP/SMAP checks.
- Prefer explicit `strlcpy`/`snprintf` over unsafe string functions.
- Add or update `selftest` / `tests/qemu_test.py` checks for new subsystems.
