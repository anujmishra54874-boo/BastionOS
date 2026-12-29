# BastionOS

[![BastionOS CI](https://github.com/anujmishra54874-boo/BastionOS/actions/workflows/ci.yml/badge.svg)](https://github.com/anujmishra54874-boo/BastionOS/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/anujmishra54874-boo/BastionOS?color=10B981)](https://github.com/anujmishra54874-boo/BastionOS/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Arch: x86_64](https://img.shields.io/badge/Arch-x86__64-00F5D4.svg)](#architecture)
[![Zero Linux Code](https://img.shields.io/badge/Kernel-100%25%20From%20Scratch-50FA7B.svg)](#architecture)

> **BastionOS v2.0.0 ("Aegis Desktop")** is a **simple, Windows-style cybersecurity operating system built 100% from scratch** in **freestanding C11 and NASM Assembly** — zero Linux code, zero external kernel libraries.

Just boot the ISO and start clicking — **no command line or startup password required!**

![BastionOS v2.0 Desktop](https://github.com/anujmishra54874-boo/BastionOS/releases/download/v2.0.0/bastion-desktop.png)

---

## Easy to Use — Like Windows!

When you turn on BastionOS, it opens straight into a **clean, familiar graphical desktop** with:
- **Start Menu** (bottom-left) — every app explained in plain English, plus **Lock**, **Restart**, and **Shut Down**
- **Bottom Taskbar & System Tray** — switch between open windows, see your **Firewall shield (`SAFE`/`OPEN`)**, **Network status**, and live **UTC Clock**
- **Draggable, Minimizable, Closable Windows** with smooth double-buffered rendering and PS/2 mouse support
- **8 Built-In Point-and-Click Apps**:
  1. **Security Center** — Big shield dashboard, live security score bar, one-click Firewall / Threat Detector toggles, and a **Run Safety Check** button
  2. **File Explorer** — Familiar folder sidebar (`Home`, `System`, `Logs`, `Security`, `Apps`, `SysInfo`), click folders to browse, click files to read in Notepad
  3. **Network & Port Radar** — One-click **Test Connection (Ping)**, **Scan Gateway Ports**, and **Save Capture (`.pcap`)**
  4. **Password & Secret Vault** — Visual password strength meter (red → green + crack time) and one-click ChaCha20-Poly1305 secret encryption
  5. **Bastion Terminal** — Optional classic terminal inside a window with 60+ advanced cybersecurity commands
  6. **Notepad** — Read and write files or save personal notes effortlessly
  7. **Task Manager** — Live RAM usage bar, running tasks, and detected PCI hardware
  8. **Settings** — Switch desktop themes (**Midnight Blue**, **Emerald**, **Slate**, **Amber**), lock screen, or switch to classic CLI mode

![BastionOS Start Menu and File Explorer](https://github.com/anujmishra54874-boo/BastionOS/releases/download/v2.0.0/bastion-apps.png)

---

## Quick Start (Try It in 30 Seconds)

### Option A: Download the Ready-to-Boot ISO
1. Download **`bastionos-x86_64.iso`** from the [Latest Release](https://github.com/anujmishra54874-boo/BastionOS/releases/latest).
2. Boot it in **QEMU**, **VirtualBox**, **VMware**, or write it to a USB drive (hybrid BIOS + UEFI ISO):

```bash
qemu-system-x86_64 \
  -cdrom bastionos-x86_64.iso \
  -m 256M \
  -cpu qemu64,+smep,+smap,+rdrand \
  -netdev user,id=net0 \
  -device e1000,netdev=net0 \
  -serial stdio -no-reboot
```

> **No startup password required!** BastionOS opens directly to the desktop.
>
> <details>
> <summary>Optional: Screen Lock & Advanced CLI Accounts</summary>
> If you optionally click <b>Start → Lock</b> or boot into classic console mode with login enabled (`bastion.login=1`), the live-image starter user is `secops` (change anytime via `passwd` in Terminal). These accounts only exist inside the isolated live VM image and are never linked to your PC or GitHub account.
> </details>

### Option B: Build From Source (Ubuntu / Debian / WSL)
```bash
sudo apt-get install -y build-essential nasm grub-pc-bin grub-efi-amd64-bin \
  grub-common xorriso mtools dosfstools qemu-system-x86 python3 python3-pil
make all
make run        # Interactive graphical desktop in QEMU
make test       # Automated GUI + Ring 3 + crypto + networking test suite
```

---

## Real Cybersecurity Power Under the Hood

Every feature runs on **100% original freestanding C11 + x86_64 NASM code** (zero Linux kernel code):
- **CPU & Memory Hardening (94/100 score)**: `CR0.WP`, `EFER.NXE`, `CR4.SMEP`, `CR4.SMAP`, strict kernel **W^X** (`text_viol=0 data_exec=0`), global CSPRNG-seeded **stack canaries**, hardened heap (magic headers, tail redzones, double-free blocking, `0xDE` poison-on-free), zero-on-free PMM, and **CVE-2012-0217** `SYSRET` canonical check
- **Real Ring 3 (CPL=3) Isolation**: W^X ELF64 loader, isolated per-process PML4 page tables, unmapped stack guard pages, `SYSCALL`/`SYSRET` + `int 0x80` ABI, irreversible capability dropping, and trapped `#GP` fault containment
- **Custom TCP/IP Stack (Intel e1000 Gigabit NIC)**: Ethernet II, ARP (with spoof detection), IPv4, ICMP (`ping`), UDP, DNS, stateful TCP (`scan`, `nc`, `httpget`)
- **Inline Defense & Forensics**: L3/L4 Firewall, real-time BastionIDS (8 signatures), promiscuous packet sniffer + `libpcap v2.4` export, TCP port scanner, File Integrity Monitor (FIM), and SHA-256 hash-chained tamper-evident Audit Log
- **Verified Cryptography (NIST/FIPS/RFC self-tested at boot)**: SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256, AES-256, ChaCha20-Poly1305 AEAD, ChaCha20 CSPRNG, CRC32, Base64

---

## Architecture

```
+-------------------------------------------------------------------+
|  Aegis Desktop (Windows-Style GUI, PS/2 Mouse, Taskbar, Start)    |
|  8 Apps: Security | Files | Network | Vault | Term | Notes | ...  |
+-------------------------------------------------------------------+
|  BastionSH (60+ CLI commands)  |  Ring 3 ELF64 (/bin/hello, ...)  |
+-------------------------------------------------------------------+
|  SYSCALL/SYSRET + int 0x80 (CVE-2012-0217 safe, capability-gated) |
+-------------+---------------+-------------------+-----------------+
| Security    | Net Stack     | VFS               | Crypto Suite    |
| Firewall    | HTTP / DNS    | ramfs + /proc     | SHA-256 / 512   |
| BastionIDS  | TCP / UDP     | FIM SHA-256       | HMAC / PBKDF2   |
| Sniffer/PCAP| ICMP / IPv4   | Vault AEAD        | AES-256         |
| Audit Chain | ARP / Eth II  | POSIX rwx + UID   | ChaCha20-Poly   |
+-------------+---------------+-------------------+-----------------+
| Higher-Half x86_64 Kernel + 2D Compositor + PMM/VMM/W^X + Heap    |
| Drivers: FB 1024x768 | PS/2 Mouse/Kbd | PCI | RTC | ACPI | e1000  |
+-------------------------------------------------------------------+
```

Deep docs: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) • [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) • [CHANGELOG.md](CHANGELOG.md) • [ROADMAP.md](ROADMAP.md)

---

## Contributing
BastionOS is open source under **GPL-3.0**. Contributions of drivers, GUI polish, apps, protocols, tests, and docs are warmly welcome!
- Read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Report security issues privately via [SECURITY.md](SECURITY.md)

## Disclaimer
Built-in network analysis tools (`scan`, `arpscan`, `sniff`, `hashaudit`) are intended strictly for **authorized security testing, defense, education, and research**.
