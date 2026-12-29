#include <bastion/crypto.h>
#include <bastion/arch.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static uint8_t  g_key[32];
static uint8_t  g_nonce[12];
static uint32_t g_counter = 1;
static uint64_t g_bytes_out = 0;
static uint64_t g_reseeds = 0;
static bool     g_hw_rng = false;

void csprng_init(void) {
    uint8_t seed[64];
    memset(seed, 0, sizeof(seed));

    uint64_t v = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t hw = 0;
        if (cpu_rdseed64(&hw)) { g_hw_rng = true; v = hw; }
        else if (cpu_rdrand64(&hw)) { g_hw_rng = true; v = hw; }
        else v = cpu_rdtsc() ^ (rtc_unix_epoch() + (uint64_t)i * 0x9E3779B97F4A7C15ULL);
        memcpy(seed + i * 8, &v, 8);
    }
    uint64_t t1 = cpu_rdtsc();
    uint64_t ep = rtc_unix_epoch();
    uint64_t pt = pit_ticks();
    memcpy(seed + 32, &t1, 8);
    memcpy(seed + 40, &ep, 8);
    memcpy(seed + 48, &pt, 8);
    uint64_t mix = (uint64_t)g_key ^ cpu_rdtsc();
    memcpy(seed + 56, &mix, 8);

    sha256_hash(seed, sizeof(seed), g_key);
    uint8_t nbuf[32];
    sha256_hash(g_key, 32, nbuf);
    memcpy(g_nonce, nbuf, 12);
    g_counter = 1;
    g_reseeds = 1;
    secure_zero(seed, sizeof(seed));
    secure_zero(nbuf, sizeof(nbuf));
}

void csprng_add_entropy(const void *data, size_t len) {
    if (!data || len == 0) return;
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, g_key, 32);
    sha256_update(&ctx, data, len);
    uint64_t tsc = cpu_rdtsc();
    sha256_update(&ctx, &tsc, sizeof(tsc));
    sha256_final(&ctx, g_key);
    g_reseeds++;
}

void csprng_bytes(uint8_t *out, size_t len) {
    uint64_t flags = irq_save();
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(g_key, g_counter++, g_nonce, block);
        size_t chunk = MIN((size_t)64, len - off);
        memcpy(out + off, block, chunk);
        off += chunk;
    }
    /* Fast key erasure / backtracking resistance */
    chacha20_block(g_key, g_counter++, g_nonce, block);
    memcpy(g_key, block, 32);
    memcpy(g_nonce, block + 32, 12);
    secure_zero(block, sizeof(block));
    g_bytes_out += len;
    irq_restore(flags);
}

uint64_t csprng_u64(void) {
    uint64_t v = 0;
    csprng_bytes((uint8_t *)&v, sizeof(v));
    return v;
}

void csprng_status(uint64_t *bytes_generated, uint64_t *reseed_count, bool *hw_rng) {
    if (bytes_generated) *bytes_generated = g_bytes_out;
    if (reseed_count) *reseed_count = g_reseeds;
    if (hw_rng) *hw_rng = g_hw_rng;
}
