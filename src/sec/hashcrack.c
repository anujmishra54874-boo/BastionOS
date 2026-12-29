#include <bastion/sec.h>
#include <bastion/crypto.h>
#include <bastion/fs.h>
#include <bastion/string.h>

static const char *common_pw[] = {
    "password", "123456", "12345678", "qwerty", "admin", "letmein",
    "welcome", "monkey", "dragon", "master", "shadow", "toor", "root",
    "bastion", "secret", "password1", "password123", "admin123", "guest"
};

/* Approximate log2 using integer arithmetic */
static int ilog2_x10(uint32_t v) {
    if (v <= 1) return 0;
    int b = 0;
    uint32_t t = v;
    while (t > 1) { t >>= 1; b++; }
    return b * 10 + (int)(((v - (1U << b)) * 10) / (1U << b));
}

void pw_evaluate(const char *pw, pw_strength_t *out) {
    memset(out, 0, sizeof(*out));
    if (!pw) { out->rating = "EMPTY"; out->crack_time = "instant"; return; }
    size_t len = strlen(pw);
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)pw[i];
        if (islower(c)) out->has_lower = true;
        else if (isupper(c)) out->has_upper = true;
        else if (isdigit(c)) out->has_digit = true;
        else out->has_sym = true;
    }
    for (size_t i = 0; i < ARRAY_LEN(common_pw); i++) {
        if (strcasecmp(pw, common_pw[i]) == 0) {
            out->is_common = true;
            break;
        }
    }

    uint32_t pool = 0;
    if (out->has_lower) pool += 26;
    if (out->has_upper) pool += 26;
    if (out->has_digit) pool += 10;
    if (out->has_sym)   pool += 33;
    if (pool == 0) pool = 1;

    out->entropy_bits = ((int)len * ilog2_x10(pool)) / 10;
    if (out->is_common) out->entropy_bits = MIN(out->entropy_bits, 12);

    out->score = MIN(100, (out->entropy_bits * 100) / 80);
    if (out->is_common || out->entropy_bits < 28) {
        out->rating = "CRITICAL/WEAK"; out->crack_time = "< 1 second";
    } else if (out->entropy_bits < 40) {
        out->rating = "WEAK"; out->crack_time = "minutes to hours";
    } else if (out->entropy_bits < 60) {
        out->rating = "MODERATE"; out->crack_time = "days to months";
    } else if (out->entropy_bits < 80) {
        out->rating = "STRONG"; out->crack_time = "centuries";
    } else {
        out->rating = "EXCELLENT"; out->crack_time = "heat death of universe";
    }
}

bool hash_dict_audit(const char *target_hex_sha256, char *found_pw, size_t cap, uint32_t *tested_out) {
    uint8_t target[32];
    if (hex_decode(target_hex_sha256, target, 32) != 32) return false;

    char wl[8192];
    ssize_t n = vfs_read_file("/usr/share/wordlists/common.txt", wl, sizeof(wl) - 1);
    if (n <= 0) return false;
    wl[n] = '\0';

    uint32_t tested = 0;
    char *save = NULL;
    char *word = strtok_r(wl, "\r\n", &save);
    while (word) {
        uint8_t digest[32];
        sha256_hash(word, strlen(word), digest);
        tested++;
        if (ct_memcmp(digest, target, 32) == 0) {
            strlcpy(found_pw, word, cap);
            if (tested_out) *tested_out = tested;
            return true;
        }
        word = strtok_r(NULL, "\r\n", &save);
    }
    if (tested_out) *tested_out = tested;
    return false;
}
