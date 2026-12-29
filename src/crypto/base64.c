#include <bastion/crypto.h>
#include <bastion/string.h>

void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2 + 0] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int hex_decode(const char *hex, uint8_t *out, size_t max_out) {
    size_t len = strlen(hex);
    if (len % 2 != 0 || len / 2 > max_out) return -1;
    for (size_t i = 0; i < len / 2; i++) {
        int hi = hex_val(hex[i * 2]);
        int lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(len / 2);
}

static const char b64_tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        if (o + 5 > out_cap) break;
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[o++] = b64_tbl[(v >> 18) & 0x3F];
        out[o++] = b64_tbl[(v >> 12) & 0x3F];
        out[o++] = (i + 1 < len) ? b64_tbl[(v >> 6) & 0x3F] : '=';
        out[o++] = (i + 2 < len) ? b64_tbl[v & 0x3F] : '=';
    }
    if (out_cap > 0) out[o < out_cap ? o : out_cap - 1] = '\0';
    return o;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int base64_decode(const char *in, uint8_t *out, size_t out_cap) {
    size_t i = 0, o = 0;
    size_t len = strlen(in);
    while (i + 3 < len) {
        if (in[i] == '=' || in[i+1] == '=') break;
        int a = b64_val(in[i]), b = b64_val(in[i+1]);
        int c = (in[i+2] == '=') ? 0 : b64_val(in[i+2]);
        int d = (in[i+3] == '=') ? 0 : b64_val(in[i+3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        if (o < out_cap) out[o++] = (uint8_t)((v >> 16) & 0xFF);
        if (in[i+2] != '=' && o < out_cap) out[o++] = (uint8_t)((v >> 8) & 0xFF);
        if (in[i+3] != '=' && o < out_cap) out[o++] = (uint8_t)(v & 0xFF);
        i += 4;
    }
    return (int)o;
}
