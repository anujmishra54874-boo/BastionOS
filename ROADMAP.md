# BastionOS Roadmap

Help push BastionOS even further! Good first issues and major milestones:

- [ ] **Persistent Disk Filesystem**: AHCI/NVMe or ATA PIO driver + FAT32 / ext2 read-write filesystem
- [ ] **SMP Multi-Core Support**: ACPI MADT parsing, Local APIC, IOAPIC, spinlocks, per-CPU runqueues
- [ ] **Userspace C Standard Library & Compiler Target**: Minimal `libc` + standalone ELF64 user tools in `/bin`
- [ ] **TLS 1.3 & SSH Client**: X25519 key exchange + HKDF + ChaCha20-Poly1305 record layer
- [ ] **Real-Time GUI Desktop**: Window compositor on framebuffer with packet-graph visualizer & IDS alert dashboard
- [ ] **KASLR & Full KPTI**: Randomized kernel virtual load offset + trampoline page tables
- [ ] **DHCP Client & IPv6**: Automatic LAN addressing and NDP/ICMPv6
- [ ] **Fuzzing Harness**: Host-side libFuzzer targets for IPv4/TCP/DNS/ELF64 parsers
- [ ] **Additional NIC Drivers**: VirtIO-Net & Realtek RTL8139
