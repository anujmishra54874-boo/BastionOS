# BastionOS

[![BastionOS CI](https://github.com/anujmishra54874-boo/BastionOS/actions/workflows/ci.yml/badge.svg)](https://github.com/anujmishra54874-boo/BastionOS/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Arch: x86_64](https://img.shields.io/badge/Arch-x86__64-00F5D4.svg)](#architecture)
[![Zero Linux Code](https://img.shields.io/badge/Kernel-100%25%20From%20Scratch-50FA7B.svg)](#architecture)

> **BastionOS v1.0.0 ("Ironclad")** is a **100% from-scratch, open-source x86_64 cybersecurity operating system** written in **freestanding C11 and NASM Assembly** — zero Linux code, zero external kernel libraries.

Built for learning, research, red/blue-team experimentation, and collaborative open-source OS development.

---

## Key Features

### 1. From-Scratch x86_64 Higher-Half Kernel
- **Multiboot2 Bootloader Trampoline**: 32-bit protected mode → 64-bit Long Mode higher-half (`0xFFFFFFFF80000000`), direct physical map (`0xFFFF800000000000`), dynamic uncacheable MMIO region (`0xFFFF900000000000`), dedicated kernel heap (`0xFFFFA00000000000`).
- **Strict Hardware Security Mitigations**:
  - `CR0.WP` (Kernel Write-Protect)
  - `EFER.NXE` (No-Execute pages)
  - `CR4.SMEP` (Supervisor Mode Execution Prevention — defeats `ret2usr`)
  - `CR4.SMAP` (Supervisor Mode Access Prevention — `stac`/`clac` guarded `copy_from_user`/`copy_to_user`)
  - `CR4.UMIP` (User-Mode Instruction Prevention)
  - **Strict W^X** on kernel `.text` (RX), `.rodata` (R+NX), `.data`/`.bss` (RW+NX) by splitting 2 MiB huge pages into 4 KiB pages
  - **Stack Canaries** (`-fstack-protector-strong`, seeded from RDRAND/CSPRNG with NUL low byte)
  - **CVE-2012-0217 Mitigation** on `SYSRET` (canonical user RIP verification + RFLAGS sanitization)
- **Hardened Memory Subsystem**: Bitmap Physical Memory Manager (zero-on-free to block cross-process leaks), 4-level paging VMM, hardened kernel heap (magic headers, tail redzone guard patterns, double-free blocking, `0xDE` poison-on-free).
- **Real Ring 3 (CPL=3) Isolation & Capabilities**: ELF64 loader enforcing W^X (rejects `PF_W | PF_X`), isolated per-process PML4 page tables, unmapped stack guard pages, fast x86_64 `SYSCALL`/`SYSRET` + `int 0x80` ABI, irreversible capability dropping, and hardware exception containment.
- **Hybrid Console & Hardware Drivers**: 1024×768 32-bit linear framebuffer console (built-in font, ANSI colors, live top status bar, 4 themes) with VGA 80×25 fallback and full COM1 serial mirror, PS/2 keyboard, PIT 1000 Hz timer, CMOS UTC RTC, PCI bus scanner, ACPI poweroff, and **Intel e1000 (82540EM) Gigabit NIC** driver with promiscuous capture mode.

### 2. Custom From-Scratch TCP/IP Network Stack
- **Ethernet II → ARP → IPv4 → ICMP / UDP / DNS / TCP / HTTP** — zero external libraries.
- Integrated RX/TX security pipeline: **Packet Sniffer → BastionIDS → Firewall → Protocol Stack**.
- Strict bounds & header-checksum validation on every incoming frame.

### 3. Built-In Cybersecurity & Cryptography Suite
- **Firewall (`fw`)**: L3/L4 allow/drop/log-drop rules with hit counters, default-deny mode, and hardened inbound defaults (blocks TCP/23, 135-139, 445, 3389).
- **Intrusion Detection System (`ids`)**: Real-time detection for SYN scans, NULL/XMAS/FIN stealth scans, ARP spoofing, ICMP floods, IPv4 Land attacks, cleartext credential leaks, SQLi/XSS payloads, and x86 `0x90` NOP sleds.
- **Packet Sniffer (`sniff`, `pcap`)**: Promiscuous capture with protocol/port filtering, hex+ASCII dump, and **libpcap v2.4 (`.pcap`) export** readable in Wireshark.
- **Reconnaissance (`scan`, `arpscan`)**: TCP port scanner with service detection & banner grabbing, plus subnet ARP sweep.
- **Tamper-Evident Audit Log (`audit`)**: SHA-256 hash-chained log of auth, capability denials, syscall blocks, firewall drops, IDS alerts, Ring 3 faults, and FIM alerts — `audit verify` proves integrity; `audit tampertest` proves 1-bit tamper detection.
- **File Integrity Monitor (`fim`)**: SHA-256 baseline verification across critical `/etc` and `/bin` files.
- **Encrypted Secret Vault (`vault`)**: Authenticated encryption using **ChaCha20-Poly1305 AEAD + PBKDF2-HMAC-SHA256**.
- **From-Scratch Verified Crypto** (NIST/FIPS/RFC self-tested on boot):
  - FIPS 180-4 **SHA-256** & **SHA-512**
  - RFC 4231 **HMAC-SHA256** & RFC 7914 **PBKDF2-HMAC-SHA256**
  - FIPS 197 **AES-256** (block + CTR)
  - RFC 8439 **ChaCha20 + Poly1305 AEAD**
  - ChaCha20 **CSPRNG** (RDSEED/RDRAND + TSC/RTC/keyboard/NIC jitter + fast key erasure)
  - IEEE **CRC32**, **Base64**, constant-time `ct_memcmp`, `secure_zero`.
- **Password & Hash Auditing (`pwstrength`, `hashaudit`)**: Entropy estimation, crack-time rating, and built-in dictionary SHA-256 auditor.

---

## Architecture

```
+-------------------------------------------------------------------+
|  BastionSH (60+ commands, history, tab-complete, >, >>, ;)        |
|  Ring 3 ELF64 Apps: /bin/hello  /bin/capdrop  /bin/fault          |
+-------------------------------------------------------------------+
|  SYSCALL/SYSRET + int 0x80 (CVE-2012-0217 safe, capability-gated) |
+-------------+---------------+-------------------+-----------------+
| Security    | Net Stack     | VFS               | Crypto Suite    |
| Firewall    | HTTP / DNS    | ramfs + /proc     | SHA-256 / 512   |
| BastionIDS  | TCP / UDP     | POSIX rwx + UID   | HMAC / PBKDF2   |
| Sniffer/PCAP| ICMP / IPv4   | FIM SHA-256       | AES-256         |
| Port Scan   | ARP / Eth II  | Vault AEAD        | ChaCha20-Poly   |
| Audit Chain |               |                   | CSPRNG          |
+-------------+---------------+-------------------+-----------------+
| Kernel Core: Sched | Auth/RBAC | Caps | Hardened Heap | PMM | VMM |
+-------------------------------------------------------------------+
| Arch x86_64: Multiboot2 | GDT/TSS | IDT/IST | PIC/PIT | SMEP/SMAP |
| Drivers:     FB 1024x768 | VGA | COM1 | PS/2 | PCI | RTC | e1000  |
+-------------------------------------------------------------------+
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for deep technical details.

---

## Quick Start

### Option A: Download Prebuilt Bootable ISO
Grab the latest `bastionos-x86_64.iso` from **GitHub Releases** or **Actions Artifacts**, then run it in QEMU:

```bash
qemu-system-x86_64 \
  -cdrom bastionos-x86_64.iso \
  -m 256M \
  -cpu qemu64,+smep,+smap,+rdrand \
  -netdev user,id=net0 \
  -device e1000,netdev=net0 \
  -serial stdio -no-reboot
```

It also boots cleanly in VirtualBox, VMware, Bochs, and on bare-metal x86_64 PCs (hybrid BIOS + UEFI ISO).

### Default Live Accounts
| User | Password | Role | Capabilities |
|------|----------|------|--------------|
| `secops` | `bastion` | Operator | Net Raw/Admin/Scan, Audit Read, IDS, User Exec, Crypto |
| `analyst` | `analyst` | Analyst | Net Raw, Audit Read, User Exec, Crypto |
| `guest` | `guest` | Restricted | Unprivileged (no security caps) |
| `root` | `bastion-root` | Superadmin | All capabilities (`su root`) |

*(Passwords are salted & hashed at boot via PBKDF2-HMAC-SHA256 with constant-time comparison and 5-attempt lockout.)*

### Option B: Build From Source (Ubuntu/Debian/WSL)
```bash
sudo apt-get install -y build-essential nasm grub-pc-bin grub-efi-amd64-bin \
  grub-common xorriso mtools dosfstools qemu-system-x86 python3 python3-pil
make all
make run        # Interactive graphical QEMU
make test       # Automated end-to-end QEMU test suite
```

---

## Try These Commands First
```text
help                       # Full command list
selftest                   # Crypto, W^X, heap, audit, vault, FIM & Ring 3 tests
hardening                  # Live kernel mitigation score (0-100)
usertest                   # Run /bin/hello, /bin/capdrop, /bin/fault in Ring 3
ifconfig                   # Inspect Intel e1000 NIC
ping 10.0.2.2 3            # Real ICMP echo via custom IPv4 stack
scan 10.0.2.2 1-100        # TCP port scan + banner grabbing
fw status                  # Inspect firewall rules & hit counters
ids status                 # Check real-time BastionIDS alerts
audit verify               # Verify SHA-256 hash-chained audit log
audit tampertest           # Prove 1-bit tampering is caught instantly
vault seal /tmp/v pass msg # ChaCha20-Poly1305 encrypted secret storage
theme matrix               # Switch console theme (cyber|matrix|amber|ocean)
```

---

## Contributing
BastionOS is open source under **GPL-3.0**. Everyone is welcome to contribute drivers, filesystems, protocols, security tools, docs, and fuzz tests!
- Read [CONTRIBUTING.md](CONTRIBUTING.md)
- Check [ROADMAP.md](ROADMAP.md) for open milestones
- Report security issues per [SECURITY.md](SECURITY.md)

## Disclaimer
BastionOS's built-in reconnaissance tools (`scan`, `arpscan`, `sniff`, `hashaudit`) are provided strictly for **authorized security testing, defense, education, and research** on networks and systems you own or have explicit permission to assess.
