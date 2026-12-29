#include <bastion/crypto.h>
#include <bastion/string.h>

/* RFC 8439 ChaCha20 + Poly1305 AEAD */
static inline uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}
static inline void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFF);
}
static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16], w[16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) s[4 + i] = load32_le(key + i * 4);
    s[12] = counter;
    s[13] = load32_le(nonce + 0);
    s[14] = load32_le(nonce + 4);
    s[15] = load32_le(nonce + 8);
    memcpy(w, s, sizeof(s));

    for (int i = 0; i < 10; i++) {
        QR(w[0], w[4], w[8],  w[12]);
        QR(w[1], w[5], w[9],  w[13]);
        QR(w[2], w[6], w[10], w[14]);
        QR(w[3], w[7], w[11], w[15]);
        QR(w[0], w[5], w[10], w[15]);
        QR(w[1], w[6], w[11], w[12]);
        QR(w[2], w[7], w[8],  w[13]);
        QR(w[3], w[4], w[9],  w[14]);
    }
    for (int i = 0; i < 16; i++) store32_le(out + i * 4, w[i] + s[i]);
    secure_zero(s, sizeof(s));
    secure_zero(w, sizeof(w));
}

void chacha20_crypt(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                    const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, ks);
        size_t chunk = MIN((size_t)64, len - off);
        for (size_t i = 0; i < chunk; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += chunk;
    }
    secure_zero(ks, sizeof(ks));
}

/* Poly1305 (RFC 8439, donna 5x26-bit limbs) */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} poly1305_state_t;

static void poly1305_blocks(poly1305_state_t *st, const uint8_t *m, size_t bytes, bool final_blk) {
    uint32_t hibit = final_blk ? 0 : (1U << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        h0 += (load32_le(m + 0)) & 0x3FFFFFF;
        h1 += (load32_le(m + 3) >> 2) & 0x3FFFFFF;
        h2 += (load32_le(m + 6) >> 4) & 0x3FFFFFF;
        h3 += (load32_le(m + 9) >> 6) & 0x3FFFFFF;
        h4 += (load32_le(m + 12) >> 8) | hibit;

        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3FFFFFF; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3FFFFFF; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3FFFFFF; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3FFFFFF; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3FFFFFF; h0 += c * 5;
        c = h0 >> 26;             h0 &= 0x3FFFFFF;               h1 += c;

        m += 16;
        bytes -= 16;
    }
    st->h[0]=h0; st->h[1]=h1; st->h[2]=h2; st->h[3]=h3; st->h[4]=h4;
}

static void poly1305_init_st(poly1305_state_t *st, const uint8_t key[32]) {
    st->r[0] = (load32_le(key + 0)) & 0x3FFFFFF;
    st->r[1] = (load32_le(key + 3) >> 2) & 0x3FFFF03;
    st->r[2] = (load32_le(key + 6) >> 4) & 0x3FFC0FF;
    st->r[3] = (load32_le(key + 9) >> 6) & 0x3F03FFF;
    st->r[4] = (load32_le(key + 12) >> 8) & 0x00FFFFF;
    for (int i = 0; i < 5; i++) st->h[i] = 0;
    for (int i = 0; i < 4; i++) st->pad[i] = load32_le(key + 16 + i * 4);
}

static void poly1305_finish_st(poly1305_state_t *st, uint8_t tag[16]) {
    uint32_t h0=st->h[0], h1=st->h[1], h2=st->h[2], h3=st->h[3], h4=st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3FFFFFF; h2 += c;
    c = h2 >> 26; h2 &= 0x3FFFFFF; h3 += c;
    c = h3 >> 26; h3 &= 0x3FFFFFF; h4 += c;
    c = h4 >> 26; h4 &= 0x3FFFFFF; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3FFFFFF; h1 += c;

    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3FFFFFF;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3FFFFFF;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3FFFFFF;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3FFFFFF;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = ((h0) | (h1 << 26)) & 0xFFFFFFFF;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFF;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFF;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFF;

    uint64_t f;
    f = (uint64_t)h0 + st->pad[0];                h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32);    h3 = (uint32_t)f;

    store32_le(tag + 0, h0);
    store32_le(tag + 4, h1);
    store32_le(tag + 8, h2);
    store32_le(tag + 12, h3);
    secure_zero(st, sizeof(*st));
}

static void poly1305_feed_padded(poly1305_state_t *st, const uint8_t *data, size_t len) {
    size_t full = len & ~((size_t)15);
    if (full) poly1305_blocks(st, data, full, false);
    size_t rem = len - full;
    if (rem) {
        uint8_t pad[16];
        memset(pad, 0, 16);
        memcpy(pad, data + full, rem);
        poly1305_blocks(st, pad, 16, false);
    }
}

void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]) {
    poly1305_state_t st;
    poly1305_init_st(&st, key);
    size_t full = len & ~((size_t)15);
    if (full) poly1305_blocks(&st, msg, full, false);
    size_t rem = len - full;
    if (rem) {
        uint8_t last[16];
        memset(last, 0, 16);
        memcpy(last, msg + full, rem);
        last[rem] = 1;
        poly1305_blocks(&st, last, 16, true);
    }
    poly1305_finish_st(&st, tag);
}

void chacha20_poly1305_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]) {
    uint8_t otk_block[64];
    chacha20_block(key, 0, nonce, otk_block);
    chacha20_crypt(key, 1, nonce, pt, ct, pt_len);

    poly1305_state_t st;
    poly1305_init_st(&st, otk_block);
    if (aad && aad_len) poly1305_feed_padded(&st, aad, aad_len);
    if (ct && pt_len)   poly1305_feed_padded(&st, ct, pt_len);
    uint8_t lens[16];
    store64_le(lens + 0, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)pt_len);
    poly1305_blocks(&st, lens, 16, false);
    poly1305_finish_st(&st, tag);
    secure_zero(otk_block, sizeof(otk_block));
}

bool chacha20_poly1305_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt) {
    uint8_t otk_block[64];
    chacha20_block(key, 0, nonce, otk_block);

    poly1305_state_t st;
    poly1305_init_st(&st, otk_block);
    if (aad && aad_len) poly1305_feed_padded(&st, aad, aad_len);
    if (ct && ct_len)   poly1305_feed_padded(&st, ct, ct_len);
    uint8_t lens[16];
    store64_le(lens + 0, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_blocks(&st, lens, 16, false);
    uint8_t calc[16];
    poly1305_finish_st(&st, calc);
    secure_zero(otk_block, sizeof(otk_block));

    if (ct_memcmp(calc, tag, 16) != 0) {
        secure_zero(calc, sizeof(calc));
        return false;
    }
    secure_zero(calc, sizeof(calc));
    chacha20_crypt(key, 1, nonce, ct, pt, ct_len);
    return true;
}
