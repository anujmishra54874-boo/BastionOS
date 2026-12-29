# BastionOS Architecture

## Virtual Memory Map (x86_64 4-Level Paging)

| Virtual Range | Purpose | Flags |
|---------------|---------|-------|
| `0x0000000000400000 .. 0x00007FFFFFFFFFFF` | Isolated Ring 3 User Space (per-process PML4[0..255]) | `U/S=1`, strict W^X |
| `0xFFFF800000000000 .. 0xFFFF80003FFFFFFF` | Direct physical map (first 1 GiB) | `U/S=0`, RW+NX |
| `0xFFFF900000000000 ..` | Dynamic uncacheable MMIO (Framebuffer, e1000 BAR0) | `U/S=0`, RW+PCD+PWT+NX + guard pages |
| `0xFFFFA00000000000 .. +64 MiB` | Hardened kernel heap | `U/S=0`, RW+NX |
| `0xFFFFFFFF80000000 ..` | Higher-half kernel image (`.text` RX, `.rodata` R+NX, `.data`/`.bss` RW+NX) | `U/S=0`, strict W^X |

## Boot Flow
1. GRUB2 loads `/boot/bastion.elf` via Multiboot2 at physical `0x00200000`.
2. `src/arch/x86_64/boot.asm` verifies CPUID/Long Mode/NX, builds 4-level page tables mapping temporary identity `0..1 GiB`, direct map, and higher-half kernel, enables `PAE`, `EFER.LME`, `EFER.NXE`, `CR0.PG|CR0.WP`, far-jumps to 64-bit mode, jumps to `higher_half_entry`, zeroes `.bss`, unmaps `PML4[0]`, and calls `kernel_main()`.
3. `kernel_main()` initializes serial, GDT/TSS, CPU hardening, PIC/IDT, PMM, VMM+W^X, heap, console (FB/VGA/COM1), CSPRNG, stack canary, PIT (1000 Hz), keyboard, VFS/ramfs/procfs, PCI/ACPI/e1000, audit chain, auth, network stack, `SYSCALL`/`SYSRET`, scheduler, and FIM baseline.

## Ring 3 `SYSCALL` / `SYSRET` GDT Layout
| Selector | Descriptor |
|----------|------------|
| `0x00` | Null |
| `0x08` | Kernel Code 64-bit (`DPL=0, L=1, RX`) |
| `0x10` | Kernel Data 64-bit (`DPL=0, RW`) |
| `0x18` (`0x1B`) | User Data 64-bit (`DPL=3, RW`) |
| `0x20` (`0x23`) | User Code 64-bit (`DPL=3, L=1, RX`) |
| `0x28` | 64-bit TSS (16 bytes, `IST1` for `#DF`/NMI) |

`IA32_STAR` = `(0x0010 << 48) | (0x0008 << 32)`, `IA32_SFMASK` clears `IF|TF|DF|IOPL|AC`.
