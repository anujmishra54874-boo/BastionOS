# BastionOS

[![BastionOS CI](https://github.com/anujmishra54874-boo/BastionOS/actions/workflows/ci.yml/badge.svg)](https://github.com/anujmishra54874-boo/BastionOS/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/anujmishra54874-boo/BastionOS?color=10B981)](https://github.com/anujmishra54874-boo/BastionOS/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Arch: x86_64](https://img.shields.io/badge/Arch-x86__64-00F5D4.svg)](#architecture)
[![Zero Linux Code](https://img.shields.io/badge/Kernel-100%25%20From%20Scratch-50FA7B.svg)](#architecture)

> **BastionOS v2.1.0 ("Aegis AI")** is a **simple, Windows-style cybersecurity operating system with a built-in Free LLM AI Assistant**, built **100% from scratch** in **freestanding C11 and NASM Assembly** — zero Linux code, zero external kernel libraries.

Just boot the ISO and start clicking — **no command line or startup password required!**

![BastionOS v2.1 Desktop](https://github.com/anujmishra54874-boo/BastionOS/releases/download/v2.1.0/bastion-desktop.png)

---

## Easy to Use — Like Windows + Built-In Free AI!

When you turn on BastionOS, it opens straight into a **clean, familiar graphical desktop** with **9 point-and-click apps**:
1. **Security Center** — Big shield dashboard, live `94/100` score bar, one-click Firewall / Threat Detector toggles, and **Run Safety Check**
2. **Bastion AI Assistant** *(NEW in v2.1!)* — Chat with **free LLMs** (**Google Gemini Free API**, **Groq Free**, **OpenRouter `:free`**, or **100% offline Ollama**), with one-click buttons like **"Am I safe?"** that feed live OS security status right to the AI
3. **File Explorer** — Folder sidebar (`Home`, `System`, `Logs`, `Security`, `Apps`, `SysInfo`), breadcrumb bar, click files to open in Notepad
4. **Network & Port Radar** — One-click **Test Connection (Ping)**, **Scan Gateway Ports**, and **Save Capture (`.pcap`)**
5. **Password & Secret Vault** — Visual password strength meter (red → green + crack time) + one-click ChaCha20-Poly1305 encryption
6. **Bastion Terminal** — Optional classic terminal inside a window with 60+ advanced security commands (including `ai`)
7. **Notepad** — Read and write files or save notes effortlessly
8. **Task Manager** — Live RAM usage bar, running tasks, and detected PCI hardware
9. **Settings** — 4 themes (**Midnight Blue**, **Emerald**, **Slate**, **Amber**), optional Lock Screen, or switch to classic CLI

![BastionOS AI Assistant](https://github.com/anujmishra54874-boo/BastionOS/releases/download/v2.1.0/bastion-ai.png)

---

## Free LLM AI Setup (100% Free-Only Default, Zero Credits Used!)

Keep any optional free API key **safely on your PC** (never inside the ISO or GitHub!). Paid/credit fallback is **OFF by default** (`BASTION_ALLOW_PAID_FALLBACK=0`) so your credits are never used.

**Easy Windows launcher:** Download **`Start-BastionAI.bat`** and **`bastion_ai_bridge.py`** from the release into the same folder, then double-click **`Start-BastionAI.bat`**!

**Or from terminal (Windows/Linux/macOS):**
```bash
# Pick ANY one free option (or none for local Ollama / offline helper):
export FREELLMAPI_URL="https://freellmapi-889981044895.asia-south1.run.app" # Optional FreeLLMAPI gateway
export FREELLMAPI_API_KEY="your-unified-key"        # FreeLLMAPI unified key (from Keys page)
# OR: export GEMINI_API_KEY="your-free-gemini-key"  # Google Gemini Free Tier (aistudio.google.com)
# OR: export GROQ_API_KEY="your-free-groq-key"      # Groq Free Tier (console.groq.com)
# OR: export OPENROUTER_API_KEY="your-free-key"     # OpenRouter :free models (openrouter.ai)
# OR: start Ollama locally (100% offline & free!)

python3 tools/bastion_ai_bridge.py
```

If one free provider hits its rate limit (HTTP `429`), the bridge puts it on a 60-second cooldown and automatically switches to the next free provider, local Ollama, or the built-in offline security helper. Full details: [docs/AI_INTEGRATION.md](docs/AI_INTEGRATION.md).

---

## Quick Start (Boot the ISO)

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

---

## Real Cybersecurity Power Under the Hood
- **CPU & Memory Hardening (94/100 score)**: `CR0.WP`, `EFER.NXE`, `CR4.SMEP`, `CR4.SMAP`, strict kernel **W^X** (`text_viol=0 data_exec=0`), global CSPRNG-seeded **stack canaries**, hardened heap (magic headers, tail redzones, double-free blocking, `0xDE` poison-on-free), zero-on-free PMM, and **CVE-2012-0217** `SYSRET` canonical check
- **Real Ring 3 (CPL=3) Isolation**: W^X ELF64 loader, isolated per-process PML4 page tables, unmapped stack guard pages, `SYSCALL`/`SYSRET` + `int 0x80` ABI, irreversible capability dropping, and trapped `#GP` fault containment
- **Custom TCP/IP Stack (Intel e1000 Gigabit NIC)**: Ethernet II, ARP (with spoof detection), IPv4, ICMP (`ping`), UDP, DNS, stateful TCP (`scan`, `nc`, `httpget`, `http_post_json`, `ai`)
- **Inline Defense & Forensics**: L3/L4 Firewall, real-time BastionIDS (8 signatures), promiscuous packet sniffer + `libpcap v2.4` export, TCP port scanner, File Integrity Monitor (FIM), and SHA-256 hash-chained tamper-evident Audit Log
- **Verified Cryptography (NIST/FIPS/RFC self-tested at boot)**: SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256, AES-256, ChaCha20-Poly1305 AEAD, ChaCha20 CSPRNG, CRC32, Base64

Deep docs: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) • [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) • [docs/AI_INTEGRATION.md](docs/AI_INTEGRATION.md) • [CHANGELOG.md](CHANGELOG.md) • [ROADMAP.md](ROADMAP.md)

## Contributing & Disclaimer
Open source under **GPL-3.0** — read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md). Built-in network analysis tools are strictly for authorized defense, education, and research.
