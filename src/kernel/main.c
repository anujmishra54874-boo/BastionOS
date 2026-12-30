#include <bastion/kernel.h>
#include <bastion/multiboot2.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/drivers.h>
#include <bastion/crypto.h>
#include <bastion/fs.h>
#include <bastion/net.h>
#include <bastion/sec.h>
#include <bastion/gui.h>
#include <bastion/string.h>

extern char __kernel_virt_end[];

static char g_cmdline[256];

const char *kernel_cmdline(void) {
    return g_cmdline;
}

static bool cmdline_has(const char *flag) {
    return strstr(g_cmdline, flag) != NULL;
}

static void print_banner(void) {
    kprintf("\x1b[96m");
    kprintf("  ____            _   _             ___  ____  \n");
    kprintf(" | __ )  __ _ ___| |_(_) ___  _ __ / _ \\/ ___| \n");
    kprintf(" |  _ \\ / _` / __| __| |/ _ \\| '_ \\ | | \\___ \\ \n");
    kprintf(" | |_) | (_| \\__ \\ |_| | (_) | | | | |_| |___) |\n");
    kprintf(" |____/ \\__,_|___/\\__|_|\\___/|_| |_|\\___/|____/ \n");
    kprintf("\x1b[0m");
    kprintf("  \x1b[1mBastionOS v%s (%s) x86_64\x1b[0m — 100%% From-Scratch Cybersecurity OS\n",
            BASTION_VERSION_STR, BASTION_CODENAME);
    kprintf("  \x1b[90mZero Linux code | C11 + NASM | GPL-3.0 | github.com/anujmishra54874-boo/BastionOS\x1b[0m\n\n");
}

bool kernel_selftest_all(bool verbose) {
    bool ok = true;
    if (verbose) kprintf("\x1b[36m=== BastionOS Comprehensive Self-Test Suite ===\x1b[0m\n");

    /* 1. Cryptography NIST/FIPS/RFC vectors */
    bool c_ok = crypto_selftest(verbose);
    ok &= c_ok;

    /* 2. Kernel W^X protection check */
    uint64_t tv = 0, dv = 0;
    bool wx_ok = vmm_check_kernel_wx(&tv, &dv);
    if (verbose) kprintf("  [%s] Kernel W^X Page Enforcement (text_viol=%llu data_exec=%llu)\n",
                         wx_ok ? "PASS" : "FAIL", (unsigned long long)tv, (unsigned long long)dv);
    ok &= wx_ok;

    /* 3. Hardened heap redzone & integrity check */
    uint64_t bad_blk = 0;
    void *a = kmalloc(64);
    void *b = kmalloc(128);
    memset(a, 0x41, 64);
    memset(b, 0x42, 128);
    kfree(a);
    kfree(a); /* Intentional double-free test — MUST be blocked */
    kfree(b);
    heap_stats_t hs;
    heap_get_stats(&hs);
    bool h_ok = heap_verify_integrity(&bad_blk) && hs.double_free_blocked > 0;
    if (verbose) kprintf("  [%s] Hardened Heap (integrity=%s dblfree_blocked=%llu)\n",
                         h_ok ? "PASS" : "FAIL", bad_blk == 0 ? "ok" : "bad",
                         (unsigned long long)hs.double_free_blocked);
    ok &= h_ok;

    /* 4. Audit hash-chain integrity */
    uint64_t checked = 0, bad_seq = 0;
    bool a_ok = audit_verify_chain(&checked, &bad_seq);
    if (verbose) kprintf("  [%s] Tamper-Evident SHA-256 Audit Chain (%llu entries valid)\n",
                         a_ok ? "PASS" : "FAIL", (unsigned long long)checked);
    ok &= a_ok;

    /* 5. Encrypted Vault roundtrip + tamper rejection */
    const char *secret = "BastionOS-AEAD-Secret-Token-2026";
    uint8_t dec[64];
    size_t dlen = 0;
    bool v_ok = (vault_seal("/tmp/.selftest.vault", "testpass!", (const uint8_t *)secret, strlen(secret)) == 0) &&
                (vault_open("/tmp/.selftest.vault", "wrongpass", dec, sizeof(dec), &dlen) != 0) &&
                (vault_open("/tmp/.selftest.vault", "testpass!", dec, sizeof(dec), &dlen) == 0) &&
                (dlen == strlen(secret) && memcmp(dec, secret, dlen) == 0);
    vfs_unlink("/tmp/.selftest.vault");
    if (verbose) kprintf("  [%s] ChaCha20-Poly1305 Vault (seal/wrong-key-reject/open)\n",
                         v_ok ? "PASS" : "FAIL");
    ok &= v_ok;

    /* 6. FIM baseline verification */
    int fim_bad = sec_fim_verify(false);
    bool f_ok = (fim_bad == 0);
    if (verbose) kprintf("  [%s] File Integrity Monitor (mismatches=%d)\n",
                         f_ok ? "PASS" : "FAIL", fim_bad);
    ok &= f_ok;

    /* 6b. LLM JSON encoder/decoder self-test */
    bool ai_ok = llm_selftest(verbose);
    ok &= ai_ok;

    /* 7. Ring 3 ELF64 execution, cap drop & fault isolation */
    uint8_t *elf_buf = (uint8_t *)kmalloc(65536);
    ssize_t hlen = elf_buf ? vfs_read_file("/bin/hello", elf_buf, 65536) : -1;
    bool r3_ok = false;
    if (hlen > 0) {
        pid_t p1 = sched_spawn_user("hello", elf_buf, (size_t)hlen, 1000, 1000, CAP_EXEC_USER);
        int code = -1; bool faulted = false;
        if (p1 > 0 && sched_wait_pid(p1, &code, &faulted, 2000) == 0) {
            r3_ok = (code == 0 && !faulted);
        } else if (verbose) {
            kprintf("    (hello hlen=%zd pid=%d code=%d fault=%d)\n", hlen, p1, code, (int)faulted);
        }
    }
    if (verbose) kprintf("  [%s] Ring 3 ELF64 /bin/hello (SYSCALL/SYSRET)\n", r3_ok ? "PASS" : "FAIL");
    ok &= r3_ok;

    ssize_t clen = elf_buf ? vfs_read_file("/bin/capdrop", elf_buf, 65536) : -1;
    bool cd_ok = false;
    if (clen > 0) {
        pid_t p2 = sched_spawn_user("capdrop", elf_buf, (size_t)clen, 1000, 1000, CAP_AUDIT_ADMIN | CAP_EXEC_USER);
        int code = -1; bool faulted = false;
        if (p2 > 0 && sched_wait_pid(p2, &code, &faulted, 2000) == 0) {
            cd_ok = (code == 0 && !faulted);
        } else if (verbose) {
            kprintf("    (capdrop clen=%zd pid=%d code=%d fault=%d)\n", clen, p2, code, (int)faulted);
        }
    }
    if (verbose) kprintf("  [%s] Ring 3 Irreversible Capability Drop (/bin/capdrop)\n", cd_ok ? "PASS" : "FAIL");
    ok &= cd_ok;

    ssize_t flen = elf_buf ? vfs_read_file("/bin/fault", elf_buf, 65536) : -1;
    bool fl_ok = false;
    if (flen > 0) {
        pid_t p3 = sched_spawn_user("fault", elf_buf, (size_t)flen, 1000, 1000, CAP_EXEC_USER);
        int code = 0; bool faulted = false;
        if (p3 > 0 && sched_wait_pid(p3, &code, &faulted, 2000) == 0) {
            fl_ok = faulted; /* Must be caught & killed without crashing kernel */
        } else if (verbose) {
            kprintf("    (fault flen=%zd pid=%d code=%d fault=%d)\n", flen, p3, code, (int)faulted);
        }
    }
    if (elf_buf) kfree(elf_buf);
    if (verbose) kprintf("  [%s] Ring 3 Fault Containment (/bin/fault #GP trapped)\n", fl_ok ? "PASS" : "FAIL");
    ok &= fl_ok;

    if (verbose) {
        kprintf("\x1b[1mSELFTEST RESULT: %s\x1b[0m\n",
                ok ? "\x1b[92mALL PASSED\x1b[0m" : "\x1b[91mFAILURE DETECTED\x1b[0m");
    }
    return ok;
}

NORETURN void kernel_main(uint64_t magic, const mb2_info_t *mbi) {
    /* 1. Serial early init for instant debugging */
    serial_init();
    serial_puts("\n[BOOT] BastionOS v1.0.0 (Ironclad) higher-half kernel online\n");

    /* 2. Parse Multiboot2 tags */
    const mb2_tag_fb_t *fb_tag = NULL;
    const void *acpi_rsdp = NULL;
    g_cmdline[0] = '\0';

    if (magic == MULTIBOOT2_BOOTLOADER_MAGIC && mbi) {
        const uint8_t *ptr = (const uint8_t *)mbi + 8;
        const uint8_t *end = (const uint8_t *)mbi + mbi->total_size;
        while (ptr + sizeof(mb2_tag_t) <= end) {
            const mb2_tag_t *tag = (const mb2_tag_t *)ptr;
            if (tag->type == MB2_TAG_END) break;
            if (tag->type == MB2_TAG_CMDLINE) {
                const mb2_tag_string_t *s = (const mb2_tag_string_t *)tag;
                strlcpy(g_cmdline, s->string, sizeof(g_cmdline));
            } else if (tag->type == MB2_TAG_FRAMEBUFFER) {
                fb_tag = (const mb2_tag_fb_t *)tag;
            } else if (tag->type == MB2_TAG_ACPI_OLD || tag->type == MB2_TAG_ACPI_NEW) {
                const mb2_tag_acpi_t *a = (const mb2_tag_acpi_t *)tag;
                acpi_rsdp = a->rsdp;
            }
            if (tag->size == 0) break;
            ptr += ALIGN_UP(tag->size, 8);
        }
    }

    /* 3. Architecture, CPU hardening & interrupt tables */
    gdt_init();
    cpu_init();
    pic_init();
    idt_init();

    /* 4. Memory management + strict W^X + hardened heap */
    pmm_init(mbi, KERNEL_PHYS_BASE, (uint64_t)__kernel_virt_end - KERNEL_VIRT_BASE);
    vmm_init();
    vmm_apply_kernel_wx();
    heap_init();

    /* 5. Display console (1024x768 framebuffer or VGA fallback + COM1 mirror) */
    bool no_fb = cmdline_has("bastion.nofb=1");
    console_init(fb_tag, no_fb);
    print_banner();

    /* 6. Entropy pool & stack canary */
    csprng_init();
    stack_guard_init(csprng_u64());

    /* 7. Timer, keyboard & interrupts */
    pit_init(1000);
    keyboard_init();
    sti();

    pmm_stats_t ps;
    pmm_get_stats(&ps);
    const cpu_info_t *cpu = cpu_get_info();
    klog(LOG_OK, "cpu",  "%s (nx=%d wp=%d smep=%d smap=%d umip=%d rdrand=%d)",
         cpu->vendor, cpu->nx_enabled, cpu->wp_enabled,
         cpu->smep_enabled, cpu->smap_enabled, cpu->umip_enabled, cpu->has_rdrand);
    klog(LOG_OK, "mm",   "%llu MiB RAM detected, W^X enforced, hardened heap ready",
         (unsigned long long)(ps.total_bytes / (1024 * 1024)));

    /* 8. VFS, /proc & embedded Ring 3 ELF64 binaries */
    vfs_init();
    ramfs_populate_defaults();
    procfs_init();
    klog(LOG_OK, "vfs",  "ramfs + /proc initialized (/bin/hello, /bin/capdrop, /bin/fault)");

    /* 9. PCI, ACPI & Intel e1000 Gigabit NIC */
    pci_init();
    acpi_init(acpi_rsdp);
    bool has_nic = e1000_init();
    if (has_nic) {
        uint8_t mac[6];
        char macs[20];
        e1000_get_mac(mac);
        mac_format(mac, macs, sizeof(macs));
        klog(LOG_OK, "net", "Intel e1000 NIC online (MAC %s, link=%s)",
             macs, e1000_link_up() ? "UP" : "DOWN");
    } else {
        klog(LOG_WARN, "net", "No supported e1000 NIC found (offline mode)");
    }

    /* 10. Security core, audit chain, auth, network stack, syscalls & scheduler */
    audit_init();
    auth_init();
    net_init();
    syscall_init();
    sched_init();
    sec_fim_baseline();

    bool c_ok = crypto_selftest(false);
    klog(c_ok ? LOG_OK : LOG_ERROR, "crypto",
         "FIPS/RFC self-tests: %s (SHA-256/512, HMAC, PBKDF2, AES-256, ChaCha20-Poly1305)",
         c_ok ? "PASSED" : "FAILED");
    klog(LOG_SEC, "sec", "Firewall=ACTIVE | BastionIDS=ACTIVE | AuditChain=ACTIVE | SYSCALL/SYSRET=READY");

    console_update_status();
    kprintf("\n");

    if (cmdline_has("bastion.selftest=1")) {
        bool ok = kernel_selftest_all(true);
        kprintf("[BASTION_DIAG_EXIT=%d]\n", ok ? 0 : 1);
        pit_sleep_ms(200);
        acpi_poweroff();
    }

    if (cmdline_has("bastion.nogui=1") || !fb_is_active()) {
        bool autologin = !cmdline_has("bastion.login=1");
        shell_main(autologin);
    } else {
        desktop_main();
    }

    for (;;) cpu_hlt();
}
