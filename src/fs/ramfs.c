#include <bastion/fs.h>
#include <bastion/string.h>

/* Embedded Ring 3 ELF64 binaries (from objcopy -I binary) */
extern const uint8_t _binary_user_hello_elf_start[];
extern const uint8_t _binary_user_hello_elf_end[];
extern const uint8_t _binary_user_capdrop_elf_start[];
extern const uint8_t _binary_user_capdrop_elf_end[];
extern const uint8_t _binary_user_fault_elf_start[];
extern const uint8_t _binary_user_fault_elf_end[];

static void seed_text(const char *path, uint32_t mode, uid_t uid, gid_t gid, const char *content) {
    vfs_node_t *f = vfs_create_file(path, mode, uid, gid);
    if (f) vfs_write_file(path, content, strlen(content), false);
}

static void seed_bin(const char *path, const uint8_t *start, const uint8_t *end) {
    vfs_node_t *f = vfs_create_file(path, 0755, 0, 0);
    if (f) {
        size_t sz = (size_t)(end - start);
        vfs_write_file(path, start, sz, false);
    }
}

void ramfs_populate_defaults(void) {
    vfs_create_dir("/bin", 0755, 0, 0);
    vfs_create_dir("/etc", 0755, 0, 0);
    vfs_create_dir("/etc/bastion", 0755, 0, 0);
    vfs_create_dir("/root", 0700, 0, 0);
    vfs_create_dir("/home", 0755, 0, 0);
    vfs_create_dir("/home/secops", 0750, 1000, 1000);
    vfs_create_dir("/home/analyst", 0750, 1001, 1001);
    vfs_create_dir("/home/guest", 0750, 1002, 1002);
    vfs_create_dir("/var", 0755, 0, 0);
    vfs_create_dir("/var/log", 0755, 0, 0);
    vfs_create_dir("/tmp", 0777, 0, 0);
    vfs_create_dir("/usr", 0755, 0, 0);
    vfs_create_dir("/usr/share", 0755, 0, 0);
    vfs_create_dir("/usr/share/wordlists", 0755, 0, 0);
    vfs_create_dir("/proc", 0555, 0, 0);

    seed_text("/etc/hostname", 0644, 0, 0, "bastion\n");
    seed_text("/etc/os-release", 0644, 0, 0,
              "NAME=\"BastionOS\"\n"
              "VERSION=\"1.0.0 (Ironclad)\"\n"
              "ID=bastionos\n"
              "KERNEL=\"BastionKernel x86_64 (zero Linux code)\"\n"
              "LICENSE=\"GPL-3.0\"\n"
              "HOME_URL=\"https://github.com/anujmishra54874-boo/BastionOS\"\n");
    seed_text("/etc/passwd", 0644, 0, 0,
              "root:x:0:0:superadmin:/root:/bin/bastionsh\n"
              "secops:x:1000:1000:operator:/home/secops:/bin/bastionsh\n"
              "analyst:x:1001:1001:analyst:/home/analyst:/bin/bastionsh\n"
              "guest:x:1002:1002:restricted:/home/guest:/bin/bastionsh\n");
    seed_text("/etc/bastion/firewall.conf", 0644, 0, 0,
              "# BastionOS L3/L4 Firewall Policy\n"
              "default_policy=ALLOW\n"
              "drop_tcp_23_telnet=true\n"
              "drop_tcp_445_smb_in=true\n");
    seed_text("/etc/bastion/ids.rules", 0644, 0, 0,
              "# BastionIDS Active Signature Engine\n"
              "SID:1001 SYN Stealth/Port Scan Detection\n"
              "SID:1002 XMAS / NULL / FIN Scan Detection\n"
              "SID:1003 ARP Spoofing Conflict Alert\n"
              "SID:1004 ICMP Echo Flood Threshold\n"
              "SID:1005 IPv4 Land Attack (src==dst)\n"
              "SID:1006 Cleartext Credential Leak (PASS/Basic Auth)\n"
              "SID:1007 SQLi / XSS Payload Probe\n"
              "SID:1008 x86 NOP Sled Shellcode Pattern\n");
    seed_text("/home/secops/README.txt", 0644, 1000, 1000,
              "Welcome to BastionOS v1.0 (Ironclad)!\n"
              "A 100% from-scratch x86_64 cybersecurity OS written in C11 & NASM.\n"
              "\n"
              "Quick commands to try:\n"
              "  help          - Full command reference\n"
              "  hardening     - Kernel security & CPU mitigation audit\n"
              "  selftest      - Run crypto, heap, W^X, audit & Ring 3 tests\n"
              "  ifconfig      - Inspect Intel e1000 interface\n"
              "  ping 10.0.2.2 - Real ICMP echo request\n"
              "  scan 10.0.2.2 1-100 - TCP port scanner + banner grab\n"
              "  fw status     - Stateful packet filter rules\n"
              "  ids status    - Real-time intrusion detection alerts\n"
              "  audit verify  - Verify tamper-evident SHA-256 audit chain\n"
              "  usertest      - Run Ring 3 ELF64 isolation & fault sandbox\n"
              "  vault         - ChaCha20-Poly1305 encrypted secret vault\n");
    seed_text("/root/classified.txt", 0600, 0, 0,
              "TOP SECRET: Root-only protected file (mode 0600).\n"
              "Unprivileged users are blocked by VFS POSIX permissions.\n");
    seed_text("/usr/share/wordlists/common.txt", 0644, 0, 0,
              "password\n123456\n12345678\nqwerty\nadmin\nletmein\nwelcome\n"
              "monkey\ndragon\nmaster\nshadow\nsuperman\naccess\ntoor\nroot\n"
              "bastion\nsecret\nhello\nfootball\nbaseball\nstarwars\ntrustno1\n"
              "iloveyou\nprincess\ncharlie\nsunshine\nlogin\npassw0rd\np@ssword\n"
              "cyber\nhacker\nsecurity\nfirewall\nmatrix\nadmin123\nroot123\n"
              "qwerty123\nabc123\n111111\n000000\n987654\npassword1\npassword123\n"
              "guest\nanalyst\noperator\nnetwork\npacket\nkernel\nlinux\n");

    /* Seed real Ring 3 ELF64 binaries */
    seed_bin("/bin/hello",   _binary_user_hello_elf_start,   _binary_user_hello_elf_end);
    seed_bin("/bin/capdrop", _binary_user_capdrop_elf_start, _binary_user_capdrop_elf_end);
    seed_bin("/bin/fault",   _binary_user_fault_elf_start,   _binary_user_fault_elf_end);
}
