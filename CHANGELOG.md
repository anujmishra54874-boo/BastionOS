# Changelog

## [2.1.0] - 2026-12-30 ("Aegis AI")
### Added
- **In-kernel HTTP POST + JSON LLM Client (`src/net/http.c`, `src/net/llm.c`)**: safe JSON escaping, multi-provider reply parser (Bastion Bridge, Gemini Interactions API, Ollama, OpenAI-compatible), live security telemetry injection, volatile RAM-only optional session API key
- **Bastion AI Assistant Desktop App**: 9th GUI app with provider pills (`Bridge`, `Ollama`, `OpenAI`), 1-click security prompt chips (`Am I safe?`, `Firewall tips`, `Password tips`, `What is IDS?`), rounded chat bubbles, and live latency status
- **`ai` CLI Command**: `ai <question>`, `ai explain`, `ai status`, `ai mode`, `ai model`, `ai config`, `ai key`
- **Zero-Dependency Host AI Bridge (`tools/bastion_ai_bridge.py`)**: loopback-only (`127.0.0.1:11435`) HTTPS proxy supporting Google Gemini Free API (`GEMINI_API_KEY`), Groq Free (`GROQ_API_KEY`), OpenRouter `:free` (`OPENROUTER_API_KEY`), local Ollama, and built-in offline helper
- New `docs/AI_INTEGRATION.md`, `llm_selftest()` in kernel self-test suite, and automated end-to-end AI chat + screenshot CI test

### Improved
- Polished desktop wallpaper (removed rectangular glow edge) and crisp small Terminal icon strokes inside the Start Menu
- Rearranged desktop shortcuts cleanly into a balanced 2×5 grid

## [2.0.0] - 2026-12-29 ("Aegis Desktop")
### Added
- **Windows-Style Graphical Desktop (`src/gui/desktop.c`, `src/gui/gfx.c`)**: double-buffered 1024×768 32-bit compositor with smooth gradients, drop shadows, rounded windows, draggable titlebars, minimize/close buttons, bottom taskbar, Start Menu, live UTC clock, and 4 selectable themes
- **PS/2 Mouse Driver (`src/drivers/mouse.c`)**: IRQ12 3-byte packet decoder, cursor rendering, click-to-focus, double-click icons, titlebar dragging
- **8 Point-and-Click Apps**: Security Center, File Explorer, Network & Port Radar, Password & Secret Vault, Bastion Terminal, Notepad, Task Manager, and Settings
- **Zero-friction startup**: boots straight into the friendly desktop with optional Lock Screen (removed forced startup login prompt)
- Automated CI GUI screenshot verification (`bastion-desktop.png`, `bastion-apps.png`, `bastion-cli.png`)

### Fixed
- Fixed framebuffer console `\r\n` cursor-erase bug where `erase_cursor_cell()` cleared column 0 of lines ending in `\r\n` (e.g. HTTP response headers)
- Fixed `fw status` port-range column alignment
- Updated `icmp_ping` to measure RTT after ARP resolution completes
- Added `desktop`/`gui` command to `BastionSH` to return to the GUI from CLI mode

## [1.0.0] - 2026-12-28 ("Ironclad")
### Added
- Higher-half x86_64 Multiboot2 kernel in freestanding C11 + NASM (zero Linux code)
- GDT/TSS (with IST1 for `#DF`/NMI), 256-entry IDT, 8259 PIC, 1000 Hz PIT, COM1 serial
- CPU hardening: `CR0.WP`, `EFER.NXE`, `CR4.SMEP`, `CR4.SMAP`, `CR4.UMIP`, `-fstack-protector-strong`, CVE-2012-0217 `SYSRET` check
- PMM (bitmap + zero-on-free), 4-level VMM (huge-page splitting + strict W^X), hardened kernel heap (magic headers, tail redzones, double-free blocking, poison-on-free)
- Real Ring 3 ELF64 loader (W^X enforced, isolated PML4, guard pages), `SYSCALL`/`SYSRET` + `int 0x80` ABI, `/bin/hello`, `/bin/capdrop`, `/bin/fault`
- Drivers: 1024×768 32-bit framebuffer console (status bar, ANSI colors, 4 themes), VGA fallback, PS/2 keyboard, CMOS RTC, PCI scanner, ACPI poweroff, Intel e1000 Gigabit NIC (with promiscuous mode)
- VFS with POSIX `rwx`/UID permissions, `ramfs`, dynamic `/proc`
- Full from-scratch crypto suite with boot NIST/FIPS/RFC self-tests: SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256, AES-256, ChaCha20-Poly1305 AEAD, ChaCha20 CSPRNG, CRC32, Base64
- Custom TCP/IP network stack: Ethernet II, ARP (with spoof detection), IPv4, ICMP, UDP, DNS, stateful TCP, HTTP/1.0
- Cybersecurity suite: L3/L4 Firewall, real-time BastionIDS (8 signatures), Packet Sniffer + libpcap v2.4 export, TCP Port Scanner + banner grabbing, ARP Sweeper, SHA-256 hash-chained Audit Log, FIM, ChaCha20-Poly1305 Vault, Password Strength & Hash Auditor
- BastionSH interactive shell (60+ commands, history, tab-complete, output redirection, command chaining)
- Automated GitHub Actions CI + QEMU end-to-end tests + framebuffer screenshot artifact + tagged release ISO workflow
