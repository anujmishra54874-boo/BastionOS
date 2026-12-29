#ifndef BASTION_CRYPTO_H
#define BASTION_CRYPTO_H

#include <bastion/types.h>

/* Constant-time utilities */
int  ct_memcmp(const void *a, const void *b, size_t len);
void secure_zero(void *ptr, size_t len);

/* SHA-256 (FIPS 180-4) */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} sha256_ctx_t;

void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const void *data, size_t len);
void sha256_final(sha256_ctx_t *ctx, uint8_t digest[32]);
void sha256_hash(const void *data, size_t len, uint8_t digest[32]);

/* HMAC-SHA256 (RFC 2104 / RFC 4231) */
void hmac_sha256(const void *key, size_t key_len, const void *msg, size_t msg_len, uint8_t out[32]);

/* PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 6070) */
void pbkdf2_sha256(const void *pass, size_t pass_len,
                   const void *salt, size_t salt_len,
                   uint32_t iterations, uint8_t *dk, size_t dk_len);

/* SHA-512 (FIPS 180-4) */
typedef struct {
    uint64_t state[8];
    uint64_t bitlen_lo;
    uint64_t bitlen_hi;
    uint8_t  data[128];
    size_t   datalen;
} sha512_ctx_t;

void sha512_init(sha512_ctx_t *ctx);
void sha512_update(sha512_ctx_t *ctx, const void *data, size_t len);
void sha512_final(sha512_ctx_t *ctx, uint8_t digest[64]);
void sha512_hash(const void *data, size_t len, uint8_t digest[64]);

/* AES-256 (FIPS 197) */
typedef struct {
    uint32_t rk[60]; /* 15 round keys x 4 words */
} aes256_ctx_t;

void aes256_init(aes256_ctx_t *ctx, const uint8_t key[32]);
void aes256_encrypt_block(const aes256_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes256_decrypt_block(const aes256_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes256_ctr_crypt(const uint8_t key[32], const uint8_t nonce[16],
                      const uint8_t *in, uint8_t *out, size_t len);

/* ChaCha20 & Poly1305 AEAD (RFC 8439) */
void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
void chacha20_crypt(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                    const uint8_t *in, uint8_t *out, size_t len);
void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]);
void chacha20_poly1305_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]);
bool chacha20_poly1305_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt);

/* CSPRNG */
void csprng_init(void);
void csprng_add_entropy(const void *data, size_t len);
void csprng_bytes(uint8_t *out, size_t len);
uint64_t csprng_u64(void);
void csprng_status(uint64_t *bytes_generated, uint64_t *reseed_count, bool *hw_rng);

/* Base64 & Hex */
void hex_encode(const uint8_t *in, size_t len, char *out);
int  hex_decode(const char *hex, uint8_t *out, size_t max_out);
size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);
int    base64_decode(const char *in, uint8_t *out, size_t out_cap);

/* CRC32 & Internet Checksum */
uint32_t crc32_compute(const void *data, size_t len);
uint16_t inet_checksum(const void *data, size_t len);
uint16_t inet_pseudo_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                              const void *payload, uint16_t len);

/* Self-test suite against NIST/FIPS/RFC vectors */
bool crypto_selftest(bool verbose);

#endif /* BASTION_CRYPTO_H */
