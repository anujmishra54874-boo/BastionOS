#include <bastion/crypto.h>
#include <bastion/string.h>

uint32_t crc32_compute(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ ((crc & 1) ? 0xEDB88320U : 0U);
        }
    }
    return ~crc;
}

uint16_t inet_checksum(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)p[i] << 8) | (uint32_t)p[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)p[i] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFF);
}

uint16_t inet_pseudo_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                              const void *payload, uint16_t len) {
    uint32_t sum = 0;
    const uint8_t *s = (const uint8_t *)&src_ip;
    const uint8_t *d = (const uint8_t *)&dst_ip;
    sum += ((uint32_t)s[0] << 8) | s[1];
    sum += ((uint32_t)s[2] << 8) | s[3];
    sum += ((uint32_t)d[0] << 8) | d[1];
    sum += ((uint32_t)d[2] << 8) | d[3];
    sum += (uint32_t)proto;
    sum += (uint32_t)len;

    const uint8_t *p = (const uint8_t *)payload;
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)p[i] << 8) | p[i + 1];
        i += 2;
    }
    if (i < len) sum += (uint32_t)p[i] << 8;

    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFF);
}

/* Official NIST / FIPS / RFC Cryptographic Self-Tests */
bool crypto_selftest(bool verbose) {
    bool all_ok = true;
    char hx[130];

    /* 1. SHA-256("abc") */
    uint8_t d256[32];
    sha256_hash("abc", 3, d256);
    hex_encode(d256, 32, hx);
    bool ok_sha256 = (strcmp(hx, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    if (verbose) kprintf("  [%s] FIPS 180-4 SHA-256\n", ok_sha256 ? "PASS" : "FAIL");
    all_ok &= ok_sha256;

    /* 2. SHA-512("abc") */
    uint8_t d512[64];
    sha512_hash("abc", 3, d512);
    hex_encode(d512, 64, hx);
    bool ok_sha512 = (strcmp(hx,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") == 0);
    if (verbose) kprintf("  [%s] FIPS 180-4 SHA-512\n", ok_sha512 ? "PASS" : "FAIL");
    all_ok &= ok_sha512;

    /* 3. HMAC-SHA256 RFC 4231 Test Case 2 */
    uint8_t hmac[32];
    hmac_sha256("Jefe", 4, "what do ya want for nothing?", 28, hmac);
    hex_encode(hmac, 32, hx);
    bool ok_hmac = (strcmp(hx, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);
    if (verbose) kprintf("  [%s] RFC 4231 HMAC-SHA256\n", ok_hmac ? "PASS" : "FAIL");
    all_ok &= ok_hmac;

    /* 4. PBKDF2-HMAC-SHA256 ("password","salt",c=1,32B) */
    uint8_t dk[32];
    pbkdf2_sha256("password", 8, "salt", 4, 1, dk, 32);
    hex_encode(dk, 32, hx);
    bool ok_pbkdf2 = (strcmp(hx, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") == 0);
    if (verbose) kprintf("  [%s] RFC 7914 PBKDF2-HMAC-SHA256\n", ok_pbkdf2 ? "PASS" : "FAIL");
    all_ok &= ok_pbkdf2;

    /* 5. AES-256 FIPS 197 Appendix C.3 + decrypt roundtrip */
    uint8_t aes_key[32], aes_pt[16], aes_ct[16], aes_dec[16];
    for (int i = 0; i < 32; i++) aes_key[i] = (uint8_t)i;
    for (int i = 0; i < 16; i++) aes_pt[i] = (uint8_t)(i * 0x11);
    aes256_ctx_t actx;
    aes256_init(&actx, aes_key);
    aes256_encrypt_block(&actx, aes_pt, aes_ct);
    aes256_decrypt_block(&actx, aes_ct, aes_dec);
    hex_encode(aes_ct, 16, hx);
    bool ok_aes = (strcmp(hx, "8ea2b7ca516745bfeafc49904b496089") == 0) &&
                  (memcmp(aes_pt, aes_dec, 16) == 0);
    if (verbose) kprintf("  [%s] FIPS 197 AES-256 (Enc+Dec)\n", ok_aes ? "PASS" : "FAIL");
    all_ok &= ok_aes;

    /* 6. Poly1305 RFC 8439 Section 2.5.2 */
    const char *pmsg = "Cryptographic Forum Research Group";
    const uint8_t pkey[32] = {
        0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
        0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
    };
    uint8_t ptag[16];
    poly1305_mac(pkey, (const uint8_t *)pmsg, 34, ptag);
    hex_encode(ptag, 16, hx);
    bool ok_poly = (strcmp(hx, "a8061dc1305136c6c22b8baf0c0127a9") == 0);
    if (verbose) kprintf("  [%s] RFC 8439 Poly1305\n", ok_poly ? "PASS" : "FAIL");
    all_ok &= ok_poly;

    /* 7. ChaCha20-Poly1305 AEAD encrypt + decrypt + tamper rejection */
    uint8_t ckey[32], cnonce[12];
    for (int i = 0; i < 32; i++) ckey[i] = (uint8_t)(i + 0x80);
    for (int i = 0; i < 12; i++) cnonce[i] = (uint8_t)i;
    const uint8_t aad[] = "BastionOS-AAD";
    const uint8_t pt[]  = "Zero-trust kernel AEAD payload";
    uint8_t ct[sizeof(pt)], dec[sizeof(pt)], tag[16];
    chacha20_poly1305_encrypt(ckey, cnonce, aad, sizeof(aad) - 1, pt, sizeof(pt) - 1, ct, tag);
    bool ok_aead = chacha20_poly1305_decrypt(ckey, cnonce, aad, sizeof(aad) - 1, ct, sizeof(pt) - 1, tag, dec) &&
                   memcmp(pt, dec, sizeof(pt) - 1) == 0;
    ct[0] ^= 0x01; /* Tamper 1 bit — MUST fail authentication */
    ok_aead &= !chacha20_poly1305_decrypt(ckey, cnonce, aad, sizeof(aad) - 1, ct, sizeof(pt) - 1, tag, dec);
    if (verbose) kprintf("  [%s] RFC 8439 ChaCha20-Poly1305 AEAD + Tamper Reject\n", ok_aead ? "PASS" : "FAIL");
    all_ok &= ok_aead;

    /* 8. CRC32("123456789") == 0xCBF43926 */
    uint32_t crc = crc32_compute("123456789", 9);
    bool ok_crc = (crc == 0xCBF43926U);
    if (verbose) kprintf("  [%s] IEEE CRC32\n", ok_crc ? "PASS" : "FAIL");
    all_ok &= ok_crc;

    return all_ok;
}
