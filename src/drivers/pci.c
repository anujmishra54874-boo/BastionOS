#include <bastion/drivers.h>

#define PCI_CONFIG_ADDR 0xCF8
#define PCI_CONFIG_DATA 0xCFC

static pci_device_t g_devices[PCI_MAX_DEVICES];
static int g_device_count = 0;

static uint32_t pci_addr(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset) {
    return (1U << 31)
         | ((uint32_t)bus << 16)
         | ((uint32_t)(slot & 0x1F) << 11)
         | ((uint32_t)(func & 0x07) << 8)
         | ((uint32_t)(offset & 0xFC));
}

uint32_t pci_read32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset) {
    outl(PCI_CONFIG_ADDR, pci_addr(bus, slot, func, offset));
    return inl(PCI_CONFIG_DATA);
}

void pci_write32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset, uint32_t val) {
    outl(PCI_CONFIG_ADDR, pci_addr(bus, slot, func, offset));
    outl(PCI_CONFIG_DATA, val);
}

uint16_t pci_read16(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset) {
    uint32_t v = pci_read32(bus, slot, func, offset & 0xFC);
    return (uint16_t)((v >> ((offset & 2) * 8)) & 0xFFFF);
}

void pci_write16(uint8_t bus, uint8_t slot, uint8_t func, uint8_t offset, uint16_t val) {
    uint32_t v = pci_read32(bus, slot, func, offset & 0xFC);
    int shift = (offset & 2) * 8;
    v &= ~(0xFFFFU << shift);
    v |= ((uint32_t)val << shift);
    pci_write32(bus, slot, func, offset & 0xFC, v);
}

static void pci_probe_func(uint8_t bus, uint8_t slot, uint8_t func) {
    uint32_t id = pci_read32(bus, slot, func, 0x00);
    uint16_t vendor = (uint16_t)(id & 0xFFFF);
    if (vendor == 0xFFFF || g_device_count >= PCI_MAX_DEVICES) return;

    pci_device_t *d = &g_devices[g_device_count++];
    d->bus = bus;
    d->slot = slot;
    d->func = func;
    d->vendor_id = vendor;
    d->device_id = (uint16_t)(id >> 16);

    uint32_t cls = pci_read32(bus, slot, func, 0x08);
    d->prog_if    = (uint8_t)((cls >> 8) & 0xFF);
    d->subclass   = (uint8_t)((cls >> 16) & 0xFF);
    d->class_code = (uint8_t)((cls >> 24) & 0xFF);

    for (int i = 0; i < 6; i++) {
        d->bar[i] = pci_read32(bus, slot, func, (uint8_t)(0x10 + i * 4));
    }
    d->irq_line = (uint8_t)(pci_read32(bus, slot, func, 0x3C) & 0xFF);
}

void pci_init(void) {
    g_device_count = 0;
    for (int bus = 0; bus < 256; bus++) {
        for (int slot = 0; slot < 32; slot++) {
            uint16_t vendor = (uint16_t)(pci_read32((uint8_t)bus, (uint8_t)slot, 0, 0x00) & 0xFFFF);
            if (vendor == 0xFFFF) continue;
            pci_probe_func((uint8_t)bus, (uint8_t)slot, 0);
            uint32_t hdr = pci_read32((uint8_t)bus, (uint8_t)slot, 0, 0x0C);
            if ((hdr >> 16) & 0x80) {
                for (int func = 1; func < 8; func++) {
                    pci_probe_func((uint8_t)bus, (uint8_t)slot, (uint8_t)func);
                }
            }
        }
    }
}

int pci_device_count(void) { return g_device_count; }

const pci_device_t *pci_get_device(int idx) {
    if (idx < 0 || idx >= g_device_count) return NULL;
    return &g_devices[idx];
}

const pci_device_t *pci_find_device(uint16_t vendor, uint16_t device) {
    for (int i = 0; i < g_device_count; i++) {
        if (g_devices[i].vendor_id == vendor && g_devices[i].device_id == device) {
            return &g_devices[i];
        }
    }
    return NULL;
}

const char *pci_class_name(uint8_t class_code, uint8_t subclass) {
    switch (class_code) {
        case 0x01: return (subclass == 0x06) ? "SATA Controller" : "Storage";
        case 0x02: return "Network Controller";
        case 0x03: return "Display Controller";
        case 0x04: return "Multimedia";
        case 0x06:
            if (subclass == 0x00) return "Host Bridge";
            if (subclass == 0x01) return "ISA Bridge";
            if (subclass == 0x04) return "PCI-to-PCI Bridge";
            return "Bridge";
        case 0x0C: return (subclass == 0x03) ? "USB Controller" : "Serial Bus";
        default:   return "PCI Device";
    }
}
