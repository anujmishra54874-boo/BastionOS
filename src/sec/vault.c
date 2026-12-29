#include <bastion/sec.h>
#include <bastion/crypto.h>
#include <bastion/fs.h>
#include <bastion/mm.h>
#include <bastion/string.h>

/* BastionVault binary container:
 * [8B magic "BSTVAULT"] [16B salt] [12B nonce] [4B pt_len LE] [pt_len ciphertext] [16B Poly1305 tag]
 */
#define VAULT_MAGIC "BSTVAULT"
#define VAULT_ITERS 500

typedef struct PACKED {
    char     magic[8];
    uint8_t  salt[16];
    uint8_t  nonce[12];
    uint32_t pt_len;
} vault_hdr_t;

int vault_seal(const char *vfs_path, const char *passphrase, const uint8_t *pt, size_t len) {
    if (!vfs_path || !passphrase || len > 32768) return -EINVAL;
    size_t total = sizeof(vault_hdr_t) + len + 16;
    uint8_t *out = (uint8_t *)kmalloc(total);
    if (!out) return -ENOMEM;

    vault_hdr_t *h = (vault_hdr_t *)out;
    memcpy(h->magic, VAULT_MAGIC, 8);
    csprng_bytes(h->salt, 16);
    csprng_bytes(h->nonce, 12);
    h->pt_len = (uint32_t)len;

    uint8_t key[32];
    pbkdf2_sha256(passphrase, strlen(passphrase), h->salt, 16, VAULT_ITERS, key, 32);

    uint8_t *ct = out + sizeof(vault_hdr_t);
    uint8_t *tag = ct + len;
    chacha20_poly1305_encrypt(key, h->nonce, (const uint8_t *)h, sizeof(*h), pt, len, ct, tag);
    secure_zero(key, sizeof(key));

    ssize_t w = vfs_write_file(vfs_path, out, total, false);
    kfree(out);
    if (w < 0) return (int)w;
    vfs_chmod(vfs_path, 0600);
    audit_log(AUDIT_CRYPTO, auth_current_uid(), "Vault sealed: %s (%zu bytes, ChaCha20-Poly1305)", vfs_path, len);
    return 0;
}

int vault_open(const char *vfs_path, const char *passphrase, uint8_t *pt_out, size_t cap, size_t *out_len) {
    uint8_t *blob = (uint8_t *)kmalloc(33000);
    if (!blob) return -ENOMEM;
    ssize_t n = vfs_read_file(vfs_path, blob, 33000);
    if (n < (ssize_t)(sizeof(vault_hdr_t) + 16)) {
        kfree(blob);
        return -EINVAL;
    }

    const vault_hdr_t *h = (const vault_hdr_t *)blob;
    if (memcmp(h->magic, VAULT_MAGIC, 8) != 0) {
        kfree(blob);
        return -ENOEXEC;
    }
    if ((size_t)n != sizeof(vault_hdr_t) + h->pt_len + 16 || h->pt_len > cap) {
        kfree(blob);
        return -EINVAL;
    }

    uint8_t key[32];
    pbkdf2_sha256(passphrase, strlen(passphrase), h->salt, 16, VAULT_ITERS, key, 32);
    const uint8_t *ct = blob + sizeof(vault_hdr_t);
    const uint8_t *tag = ct + h->pt_len;
    bool ok = chacha20_poly1305_decrypt(key, h->nonce, (const uint8_t *)h, sizeof(*h),
                                        ct, h->pt_len, tag, pt_out);
    secure_zero(key, sizeof(key));
    uint32_t plen = h->pt_len;
    kfree(blob);

    if (!ok) {
        audit_log(AUDIT_AUTH_FAIL, auth_current_uid(), "Vault decrypt/auth failed: %s", vfs_path);
        return -EPERM;
    }
    if (out_len) *out_len = plen;
    audit_log(AUDIT_CRYPTO, auth_current_uid(), "Vault opened: %s (%u bytes)", vfs_path, plen);
    return 0;
}
