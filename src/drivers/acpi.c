#include <bastion/drivers.h>
#include <bastion/string.h>

typedef struct PACKED {
    char     signature[8];
    uint8_t  checksum;
    char     oem_id[6];
    uint8_t  revision;
    uint32_t rsdt_addr;
} acpi_rsdp_t;

static bool g_has_rsdp = false;

void acpi_init(const void *rsdp_ptr) {
    if (!rsdp_ptr) return;
    const acpi_rsdp_t *r = (const acpi_rsdp_t *)rsdp_ptr;
    if (memcmp(r->signature, "RSD PTR ", 8) == 0) {
        g_has_rsdp = true;
    }
}

bool acpi_has_rsdp(void) { return g_has_rsdp; }

void acpi_poweroff(void) {
    cli();
    /* QEMU / Bochs standard ACPI shutdown ports */
    outw(0x604, 0x2000);   /* QEMU PIIX4 / modern */
    outw(0xB004, 0x2000);  /* Bochs / older QEMU */
    outw(0x4004, 0x3400);  /* VirtualBox */
    outb(0xF4, 0x00);      /* QEMU isa-debug-exit fallback */
    for (;;) cpu_hlt();
}
