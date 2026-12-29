#include <bastion/drivers.h>
#include <bastion/arch.h>
#include <bastion/mm.h>
#include <bastion/net.h>
#include <bastion/string.h>
#include <bastion/crypto.h>

/* Intel 82540EM / 82545EM / 82574L Gigabit Ethernet Driver */
#define E1000_REG_CTRL    0x0000
#define E1000_REG_STATUS  0x0008
#define E1000_REG_EERD    0x0014
#define E1000_REG_ICR     0x00C0
#define E1000_REG_IMS     0x00D0
#define E1000_REG_IMC     0x00D8
#define E1000_REG_RCTL    0x0100
#define E1000_REG_TCTL    0x0400
#define E1000_REG_TIPG    0x0410
#define E1000_REG_RDBAL   0x2800
#define E1000_REG_RDBAH   0x2804
#define E1000_REG_RDLEN   0x2808
#define E1000_REG_RDH     0x2810
#define E1000_REG_RDT     0x2818
#define E1000_REG_TDBAL   0x3800
#define E1000_REG_TDBAH   0x3804
#define E1000_REG_TDLEN   0x3808
#define E1000_REG_TDH     0x3810
#define E1000_REG_TDT     0x3818
#define E1000_REG_RAL0    0x5400
#define E1000_REG_RAH0    0x5404

#define E1000_CTRL_SLU    (1U << 6)
#define E1000_CTRL_ASDE   (1U << 5)
#define E1000_CTRL_RST    (1U << 26)

#define E1000_RCTL_EN     (1U << 1)
#define E1000_RCTL_UPE    (1U << 3)
#define E1000_RCTL_MPE    (1U << 4)
#define E1000_RCTL_BAM    (1U << 15)
#define E1000_RCTL_SECRC  (1U << 26)

#define E1000_TCTL_EN     (1U << 1)
#define E1000_TCTL_PSP    (1U << 3)

#define NUM_RX_DESC 32
#define NUM_TX_DESC 16
#define PKT_BUF_SZ  2048

typedef struct PACKED {
    uint64_t addr;
    uint16_t length;
    uint16_t checksum;
    uint8_t  status;
    uint8_t  errors;
    uint16_t special;
} e1000_rx_desc_t;

typedef struct PACKED {
    uint64_t addr;
    uint16_t length;
    uint8_t  cso;
    uint8_t  cmd;
    uint8_t  status;
    uint8_t  css;
    uint16_t special;
} e1000_tx_desc_t;

static volatile uint8_t *g_mmio = NULL;
static bool g_present = false;
static bool g_promisc = false;
static uint8_t g_mac[6];

static e1000_rx_desc_t *g_rx_descs = NULL;
static e1000_tx_desc_t *g_tx_descs = NULL;
static uint8_t *g_rx_bufs[NUM_RX_DESC];
static uint8_t *g_tx_bufs[NUM_TX_DESC];
static uint32_t g_rx_cur = 0;
static uint32_t g_tx_cur = 0;

static uint64_t g_rx_pkts = 0, g_tx_pkts = 0;
static uint64_t g_rx_bytes = 0, g_tx_bytes = 0, g_rx_drops = 0;

static inline uint32_t mmio_r32(uint32_t reg) {
    return *(volatile uint32_t *)(g_mmio + reg);
}
static inline void mmio_w32(uint32_t reg, uint32_t val) {
    *(volatile uint32_t *)(g_mmio + reg) = val;
    __asm__ volatile ("" : : : "memory");
}

static bool e1000_read_eeprom(uint8_t addr, uint16_t *out) {
    mmio_w32(E1000_REG_EERD, ((uint32_t)addr << 8) | 1U);
    for (int i = 0; i < 100000; i++) {
        uint32_t v = mmio_r32(E1000_REG_EERD);
        if (v & (1U << 4)) {
            *out = (uint16_t)(v >> 16);
            return true;
        }
    }
    return false;
}

static void e1000_read_mac(void) {
    uint16_t w0, w1, w2;
    if (e1000_read_eeprom(0, &w0) && e1000_read_eeprom(1, &w1) && e1000_read_eeprom(2, &w2)) {
        g_mac[0] = (uint8_t)(w0 & 0xFF);
        g_mac[1] = (uint8_t)(w0 >> 8);
        g_mac[2] = (uint8_t)(w1 & 0xFF);
        g_mac[3] = (uint8_t)(w1 >> 8);
        g_mac[4] = (uint8_t)(w2 & 0xFF);
        g_mac[5] = (uint8_t)(w2 >> 8);
        return;
    }
    uint32_t lo = mmio_r32(E1000_REG_RAL0);
    uint32_t hi = mmio_r32(E1000_REG_RAH0);
    g_mac[0] = (uint8_t)(lo & 0xFF);
    g_mac[1] = (uint8_t)((lo >> 8) & 0xFF);
    g_mac[2] = (uint8_t)((lo >> 16) & 0xFF);
    g_mac[3] = (uint8_t)((lo >> 24) & 0xFF);
    g_mac[4] = (uint8_t)(hi & 0xFF);
    g_mac[5] = (uint8_t)((hi >> 8) & 0xFF);
}

bool e1000_init(void) {
    static const uint16_t dev_ids[] = { 0x100E, 0x100F, 0x10D3, 0x1004, 0x153A };
    const pci_device_t *dev = NULL;
    for (size_t i = 0; i < ARRAY_LEN(dev_ids); i++) {
        dev = pci_find_device(0x8086, dev_ids[i]);
        if (dev) break;
    }
    if (!dev) return false;

    /* Enable PCI Memory Space + Bus Mastering for DMA */
    uint16_t cmd = pci_read16(dev->bus, dev->slot, dev->func, 0x04);
    cmd |= (1U << 1) | (1U << 2);
    pci_write16(dev->bus, dev->slot, dev->func, 0x04, cmd);

    uint64_t bar0_phys = (uint64_t)(dev->bar[0] & 0xFFFFFFF0U);
    if ((dev->bar[0] & 0x06) == 0x04) {
        bar0_phys |= ((uint64_t)dev->bar[1] << 32);
    }
    uint64_t virt = vmm_map_mmio(bar0_phys, 0x20000);
    if (!virt) return false;
    g_mmio = (volatile uint8_t *)virt;

    /* Disable interrupts (we poll cleanly on ticks + network waits) */
    mmio_w32(E1000_REG_IMC, 0xFFFFFFFFU);
    (void)mmio_r32(E1000_REG_ICR);

    /* Reset device */
    mmio_w32(E1000_REG_CTRL, mmio_r32(E1000_REG_CTRL) | E1000_CTRL_RST);
    for (int i = 0; i < 100000; i++) cpu_relax();
    mmio_w32(E1000_REG_IMC, 0xFFFFFFFFU);
    (void)mmio_r32(E1000_REG_ICR);

    /* Set Link Up & Auto Speed Detection */
    mmio_w32(E1000_REG_CTRL, E1000_CTRL_SLU | E1000_CTRL_ASDE);
    e1000_read_mac();

    /* Program receive address filter RAL0/RAH0 */
    uint32_t ral = (uint32_t)g_mac[0] | ((uint32_t)g_mac[1] << 8)
                 | ((uint32_t)g_mac[2] << 16) | ((uint32_t)g_mac[3] << 24);
    uint32_t rah = (uint32_t)g_mac[4] | ((uint32_t)g_mac[5] << 8) | (1U << 31);
    mmio_w32(E1000_REG_RAL0, ral);
    mmio_w32(E1000_REG_RAH0, rah);

    /* Clear multicast table */
    for (int i = 0; i < 128; i++) {
        mmio_w32((uint32_t)(0x5200 + i * 4), 0);
    }

    /* Allocate DMA descriptor rings & packet buffers (contiguous < 1 GiB) */
    uint64_t rx_desc_phys = pmm_alloc_frame();
    uint64_t tx_desc_phys = pmm_alloc_frame();
    uint64_t rx_pool_phys = pmm_alloc_frames_contig((NUM_RX_DESC * PKT_BUF_SZ) / PAGE_SIZE);
    uint64_t tx_pool_phys = pmm_alloc_frames_contig((NUM_TX_DESC * PKT_BUF_SZ) / PAGE_SIZE);
    if (!rx_desc_phys || !tx_desc_phys || !rx_pool_phys || !tx_pool_phys) return false;

    g_rx_descs = (e1000_rx_desc_t *)phys_to_virt(rx_desc_phys);
    g_tx_descs = (e1000_tx_desc_t *)phys_to_virt(tx_desc_phys);
    memset(g_rx_descs, 0, PAGE_SIZE);
    memset(g_tx_descs, 0, PAGE_SIZE);

    for (int i = 0; i < NUM_RX_DESC; i++) {
        uint64_t bp = rx_pool_phys + (uint64_t)i * PKT_BUF_SZ;
        g_rx_bufs[i] = (uint8_t *)phys_to_virt(bp);
        g_rx_descs[i].addr = bp;
        g_rx_descs[i].status = 0;
    }
    for (int i = 0; i < NUM_TX_DESC; i++) {
        uint64_t bp = tx_pool_phys + (uint64_t)i * PKT_BUF_SZ;
        g_tx_bufs[i] = (uint8_t *)phys_to_virt(bp);
        g_tx_descs[i].addr = bp;
        g_tx_descs[i].status = 1; /* DD = ready */
    }

    mmio_w32(E1000_REG_RDBAL, (uint32_t)(rx_desc_phys & 0xFFFFFFFF));
    mmio_w32(E1000_REG_RDBAH, (uint32_t)(rx_desc_phys >> 32));
    mmio_w32(E1000_REG_RDLEN, NUM_RX_DESC * sizeof(e1000_rx_desc_t));
    mmio_w32(E1000_REG_RDH, 0);
    mmio_w32(E1000_REG_RDT, NUM_RX_DESC - 1);
    g_rx_cur = 0;

    mmio_w32(E1000_REG_TDBAL, (uint32_t)(tx_desc_phys & 0xFFFFFFFF));
    mmio_w32(E1000_REG_TDBAH, (uint32_t)(tx_desc_phys >> 32));
    mmio_w32(E1000_REG_TDLEN, NUM_TX_DESC * sizeof(e1000_tx_desc_t));
    mmio_w32(E1000_REG_TDH, 0);
    mmio_w32(E1000_REG_TDT, 0);
    g_tx_cur = 0;

    /* Enable RX & TX */
    mmio_w32(E1000_REG_RCTL, E1000_RCTL_EN | E1000_RCTL_BAM | E1000_RCTL_SECRC);
    mmio_w32(E1000_REG_TCTL, E1000_TCTL_EN | E1000_TCTL_PSP | (0x10U << 4) | (0x40U << 12));
    mmio_w32(E1000_REG_TIPG, 0x0060200AU);

    g_present = true;
    return true;
}

bool e1000_is_present(void) { return g_present; }

bool e1000_link_up(void) {
    if (!g_present) return false;
    return (mmio_r32(E1000_REG_STATUS) & (1U << 1)) != 0;
}

void e1000_get_mac(uint8_t mac[6]) {
    memcpy(mac, g_mac, 6);
}

void e1000_set_promisc(bool enabled) {
    g_promisc = enabled;
    if (!g_present) return;
    uint32_t rctl = E1000_RCTL_EN | E1000_RCTL_BAM | E1000_RCTL_SECRC;
    if (enabled) rctl |= E1000_RCTL_UPE | E1000_RCTL_MPE;
    mmio_w32(E1000_REG_RCTL, rctl);
}

bool e1000_get_promisc(void) { return g_promisc; }

int e1000_send(const void *frame, size_t len) {
    if (!g_present || !frame || len == 0 || len > PKT_BUF_SZ) return -EINVAL;
    uint32_t idx = g_tx_cur;
    e1000_tx_desc_t *d = &g_tx_descs[idx];

    for (int i = 0; i < 100000 && !(d->status & 0x01); i++) cpu_relax();
    if (!(d->status & 0x01)) return -ETIMEDOUT;

    memcpy(g_tx_bufs[idx], frame, len);
    d->length = (uint16_t)len;
    d->cmd = (1U << 0) | (1U << 1) | (1U << 3); /* EOP | IFCS | RS */
    d->status = 0;

    g_tx_cur = (idx + 1) % NUM_TX_DESC;
    __asm__ volatile ("mfence" : : : "memory");
    mmio_w32(E1000_REG_TDT, g_tx_cur);

    g_tx_pkts++;
    g_tx_bytes += len;
    return (int)len;
}

void e1000_poll(void) {
    if (!g_present) return;
    static bool in_poll = false;
    if (in_poll) return;
    in_poll = true;

    for (int budget = 0; budget < 32; budget++) {
        e1000_rx_desc_t *d = &g_rx_descs[g_rx_cur];
        if (!(d->status & 0x01)) break; /* DD not set */

        uint16_t len = d->length;
        if (len >= ETH_HDR_LEN && len <= ETH_MAX_FRAME && d->errors == 0) {
            uint8_t local[ETH_MAX_FRAME];
            memcpy(local, g_rx_bufs[g_rx_cur], len);
            g_rx_pkts++;
            g_rx_bytes += len;

            /* Feed packet arrival jitter into CSPRNG */
            uint64_t j = cpu_rdtsc() ^ len;
            csprng_add_entropy(&j, sizeof(j));

            /* Recycle descriptor before calling stack */
            uint32_t done = g_rx_cur;
            d->status = 0;
            g_rx_cur = (g_rx_cur + 1) % NUM_RX_DESC;
            mmio_w32(E1000_REG_RDT, done);

            net_rx_frame(local, len);
        } else {
            g_rx_drops++;
            uint32_t done = g_rx_cur;
            d->status = 0;
            g_rx_cur = (g_rx_cur + 1) % NUM_RX_DESC;
            mmio_w32(E1000_REG_RDT, done);
        }
    }
    in_poll = false;
}

void e1000_get_stats(uint64_t *rx_pkts, uint64_t *tx_pkts, uint64_t *rx_bytes, uint64_t *tx_bytes, uint64_t *rx_drops) {
    if (rx_pkts) *rx_pkts = g_rx_pkts;
    if (tx_pkts) *tx_pkts = g_tx_pkts;
    if (rx_bytes) *rx_bytes = g_rx_bytes;
    if (tx_bytes) *tx_bytes = g_tx_bytes;
    if (rx_drops) *rx_drops = g_rx_drops;
}
