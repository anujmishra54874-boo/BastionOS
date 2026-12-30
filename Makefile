# BastionOS Build System — 100% From-Scratch x86_64 Cybersecurity OS
# Copyright (C) 2026 BastionOS Contributors (GPL-3.0)

CC      ?= gcc
LD      ?= ld
NASM    ?= nasm
OBJCOPY ?= objcopy

BUILD_DIR := build
ISO_DIR   := $(BUILD_DIR)/iso_root
KERNEL    := $(BUILD_DIR)/bastion.elf
ISO       := $(BUILD_DIR)/bastionos-x86_64.iso

# Freestanding hardened kernel compiler flags
BASE_CFLAGS := -std=gnu11 -m64 -ffreestanding -fno-builtin -fno-pie -fno-pic \
               -mcmodel=kernel -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -mno-80387 \
               -fno-asynchronous-unwind-tables -fno-unwind-tables \
               -fno-strict-aliasing -fno-common -fwrapv \
               -O2 -Wall -Wextra -Wno-unused-parameter -Isrc/include

# Real kernel stack canary protection (-fstack-protector-strong with global guard for freestanding kernels)
# Early boot/stack-guard files are compiled without stack protector.
KCFLAGS := $(BASE_CFLAGS) -fstack-protector-strong -mstack-protector-guard=global
EARLY_CFLAGS := $(BASE_CFLAGS) -fno-stack-protector

LDFLAGS := -m elf_x86_64 -T linker.ld -nostdlib -z max-page-size=0x1000 -z noexecstack --no-warn-rwx-segments
ASFLAGS := -f elf64

# User-space Ring 3 ELF64 binaries
USER_BINS := $(BUILD_DIR)/user_hello.elf $(BUILD_DIR)/user_capdrop.elf $(BUILD_DIR)/user_fault.elf
USER_OBJS := $(BUILD_DIR)/user_hello.o $(BUILD_DIR)/user_capdrop.o $(BUILD_DIR)/user_fault.o

# Architecture assembly sources
ASM_SRCS := \
	src/arch/x86_64/boot.asm \
	src/arch/x86_64/gdt_flush.asm \
	src/arch/x86_64/isr.asm \
	src/arch/x86_64/switch.asm

# Early / no-stack-protector C files
EARLY_SRCS := \
	src/kernel/stack_guard.c

# Kernel C sources
C_SRCS := \
	src/arch/x86_64/gdt.c \
	src/arch/x86_64/idt.c \
	src/arch/x86_64/pic.c \
	src/arch/x86_64/pit.c \
	src/arch/x86_64/cpu.c \
	src/arch/x86_64/serial.c \
	src/lib/string.c \
	src/lib/ctype.c \
	src/lib/printf.c \
	src/drivers/vga.c \
	src/drivers/fb.c \
	src/drivers/console.c \
	src/drivers/keyboard.c \
	src/drivers/mouse.c \
	src/drivers/pci.c \
	src/drivers/rtc.c \
	src/drivers/acpi.c \
	src/drivers/e1000.c \
	src/mm/pmm.c \
	src/mm/vmm.c \
	src/mm/heap.c \
	src/mm/uaccess.c \
	src/crypto/sha256.c \
	src/crypto/sha512.c \
	src/crypto/aes256.c \
	src/crypto/chacha20.c \
	src/crypto/csprng.c \
	src/crypto/base64.c \
	src/crypto/crc32.c \
	src/kernel/log.c \
	src/kernel/panic.c \
	src/kernel/cap.c \
	src/kernel/auth.c \
	src/kernel/audit.c \
	src/kernel/sched.c \
	src/kernel/elf.c \
	src/kernel/syscall.c \
	src/kernel/main.c \
	src/fs/vfs.c \
	src/fs/ramfs.c \
	src/fs/procfs.c \
	src/net/net.c \
	src/net/eth.c \
	src/net/arp.c \
	src/net/ipv4.c \
	src/net/icmp.c \
	src/net/udp.c \
	src/net/dns.c \
	src/net/tcp.c \
	src/net/http.c \
	src/net/llm.c \
	src/sec/firewall.c \
	src/sec/ids.c \
	src/sec/sniffer.c \
	src/sec/scanner.c \
	src/sec/sec_audit.c \
	src/sec/vault.c \
	src/sec/hashcrack.c \
	src/gui/gfx.c \
	src/gui/desktop.c \
	src/shell/shell.c

ASM_OBJS   := $(patsubst src/%.asm,$(BUILD_DIR)/%.o,$(ASM_SRCS))
EARLY_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(EARLY_SRCS))
C_OBJS     := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(C_SRCS))

.PHONY: all kernel iso run run-nographic test clean

all: iso

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

# Build standalone Ring 3 ELF64 binaries and wrap them as linker objects
$(BUILD_DIR)/user_hello.elf: src/user/user_hello.asm src/user/user.ld | $(BUILD_DIR)
	$(NASM) -f elf64 $< -o $(BUILD_DIR)/user_hello_bin.o
	$(LD) -m elf_x86_64 -T src/user/user.ld -nostdlib -z max-page-size=0x1000 $(BUILD_DIR)/user_hello_bin.o -o $@

$(BUILD_DIR)/user_capdrop.elf: src/user/user_capdrop.asm src/user/user.ld | $(BUILD_DIR)
	$(NASM) -f elf64 $< -o $(BUILD_DIR)/user_capdrop_bin.o
	$(LD) -m elf_x86_64 -T src/user/user.ld -nostdlib -z max-page-size=0x1000 $(BUILD_DIR)/user_capdrop_bin.o -o $@

$(BUILD_DIR)/user_fault.elf: src/user/user_fault.asm src/user/user.ld | $(BUILD_DIR)
	$(NASM) -f elf64 $< -o $(BUILD_DIR)/user_fault_bin.o
	$(LD) -m elf_x86_64 -T src/user/user.ld -nostdlib -z max-page-size=0x1000 $(BUILD_DIR)/user_fault_bin.o -o $@

$(BUILD_DIR)/user_hello.o: $(BUILD_DIR)/user_hello.elf
	cd $(BUILD_DIR) && $(OBJCOPY) -I binary -O elf64-x86-64 -B i386:x86-64 \
		--rename-section .data=.rodata,alloc,load,readonly,data,contents \
		user_hello.elf user_hello.o

$(BUILD_DIR)/user_capdrop.o: $(BUILD_DIR)/user_capdrop.elf
	cd $(BUILD_DIR) && $(OBJCOPY) -I binary -O elf64-x86-64 -B i386:x86-64 \
		--rename-section .data=.rodata,alloc,load,readonly,data,contents \
		user_capdrop.elf user_capdrop.o

$(BUILD_DIR)/user_fault.o: $(BUILD_DIR)/user_fault.elf
	cd $(BUILD_DIR) && $(OBJCOPY) -I binary -O elf64-x86-64 -B i386:x86-64 \
		--rename-section .data=.rodata,alloc,load,readonly,data,contents \
		user_fault.elf user_fault.o

$(BUILD_DIR)/%.o: src/%.asm
	@mkdir -p $(dir $@)
	$(NASM) $(ASFLAGS) $< -o $@

$(EARLY_OBJS): $(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(EARLY_CFLAGS) -c $< -o $@

$(C_OBJS): $(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(KCFLAGS) -c $< -o $@

kernel: $(KERNEL)

$(KERNEL): $(ASM_OBJS) $(EARLY_OBJS) $(C_OBJS) $(USER_OBJS) linker.ld
	$(LD) $(LDFLAGS) -o $@ $(ASM_OBJS) $(EARLY_OBJS) $(C_OBJS) $(USER_OBJS)
	@echo "[OK] Built kernel: $@"
	@ls -lh $@

iso: $(ISO)

$(ISO): $(KERNEL) iso/boot/grub/grub.cfg
	@mkdir -p $(ISO_DIR)/boot/grub
	cp $(KERNEL) $(ISO_DIR)/boot/bastion.elf
	cp iso/boot/grub/grub.cfg $(ISO_DIR)/boot/grub/grub.cfg
	grub-file --is-x86-multiboot2 $(ISO_DIR)/boot/bastion.elf
	grub-mkrescue -o $@ $(ISO_DIR)
	@echo "[OK] Built bootable ISO: $@"
	@ls -lh $@

run: $(ISO)
	qemu-system-x86_64 -cdrom $(ISO) -m 256M -cpu qemu64,+smep,+smap,+rdrand \
		-netdev user,id=net0 -device e1000,netdev=net0 \
		-serial stdio -no-reboot

run-nographic: $(ISO)
	qemu-system-x86_64 -cdrom $(ISO) -m 256M -cpu qemu64 \
		-netdev user,id=net0 -device e1000,netdev=net0 \
		-display none -serial stdio -no-reboot

test: $(ISO)
	python3 tests/qemu_test.py $(ISO)

clean:
	rm -rf $(BUILD_DIR)
