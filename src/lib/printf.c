#include <bastion/string.h>
#include <bastion/drivers.h>

static void emit_ch(char *buf, size_t size, size_t *pos, char c) {
    if (size > 0 && *pos < size - 1) {
        buf[*pos] = c;
    }
    (*pos)++;
}

static void emit_str(char *buf, size_t size, size_t *pos, const char *s, int width, bool left, char pad) {
    if (!s) s = "(null)";
    int len = (int)strlen(s);
    if (!left && width > len) {
        for (int i = 0; i < width - len; i++) emit_ch(buf, size, pos, pad);
    }
    for (int i = 0; i < len; i++) emit_ch(buf, size, pos, s[i]);
    if (left && width > len) {
        for (int i = 0; i < width - len; i++) emit_ch(buf, size, pos, ' ');
    }
}

static void fmt_uint(char *buf, size_t size, size_t *pos, uint64_t val,
                     unsigned base, bool upper, int width, bool left, char pad, bool neg) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[68];
    int idx = 0;
    if (val == 0) {
        tmp[idx++] = '0';
    } else {
        while (val > 0 && idx < 64) {
            tmp[idx++] = digits[val % base];
            val /= base;
        }
    }
    int total = idx + (neg ? 1 : 0);
    if (!left && pad == ' ' && width > total) {
        for (int i = 0; i < width - total; i++) emit_ch(buf, size, pos, ' ');
    }
    if (neg) emit_ch(buf, size, pos, '-');
    if (!left && pad == '0' && width > total) {
        for (int i = 0; i < width - total; i++) emit_ch(buf, size, pos, '0');
    }
    while (idx > 0) emit_ch(buf, size, pos, tmp[--idx]);
    if (left && width > total) {
        for (int i = 0; i < width - total; i++) emit_ch(buf, size, pos, ' ');
    }
}

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    size_t pos = 0;
    if (size > 0) buf[0] = '\0';

    while (*fmt) {
        if (*fmt != '%') {
            emit_ch(buf, size, &pos, *fmt++);
            continue;
        }
        fmt++;
        if (*fmt == '%') {
            emit_ch(buf, size, &pos, *fmt++);
            continue;
        }

        bool left = false;
        char pad = ' ';
        bool alt = false;
        while (*fmt == '-' || *fmt == '0' || *fmt == '#') {
            if (*fmt == '-') left = true;
            else if (*fmt == '0') pad = '0';
            else if (*fmt == '#') alt = true;
            fmt++;
        }

        int width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            fmt++;
        } else {
            while (isdigit((uint8_t)*fmt)) {
                width = width * 10 + (*fmt++ - '0');
            }
        }

        /* Optional precision for strings */
        int prec = -1;
        if (*fmt == '.') {
            fmt++;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                fmt++;
            } else {
                while (isdigit((uint8_t)*fmt)) {
                    prec = prec * 10 + (*fmt++ - '0');
                }
            }
        }

        int len_mod = 0; /* 0=int, 1=long, 2=long long, 3=size_t */
        if (*fmt == 'l') {
            len_mod = 1;
            fmt++;
            if (*fmt == 'l') { len_mod = 2; fmt++; }
        } else if (*fmt == 'z') {
            len_mod = 3;
            fmt++;
        } else if (*fmt == 'h') {
            fmt++;
            if (*fmt == 'h') fmt++;
        }

        char spec = *fmt++;
        if (spec == '\0') break;

        switch (spec) {
            case 'c': {
                char c = (char)va_arg(ap, int);
                emit_ch(buf, size, &pos, c);
                break;
            }
            case 's': {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                if (prec >= 0) {
                    int slen = (int)strnlen(s, (size_t)prec);
                    if (!left && width > slen) {
                        for (int i = 0; i < width - slen; i++) emit_ch(buf, size, &pos, ' ');
                    }
                    for (int i = 0; i < slen; i++) emit_ch(buf, size, &pos, s[i]);
                    if (left && width > slen) {
                        for (int i = 0; i < width - slen; i++) emit_ch(buf, size, &pos, ' ');
                    }
                } else {
                    emit_str(buf, size, &pos, s, width, left, ' ');
                }
                break;
            }
            case 'd':
            case 'i': {
                int64_t v = (len_mod >= 1) ? va_arg(ap, long long) : va_arg(ap, int);
                bool neg = false;
                uint64_t uv;
                if (v < 0) { neg = true; uv = (uint64_t)(-(v + 1)) + 1; }
                else uv = (uint64_t)v;
                fmt_uint(buf, size, &pos, uv, 10, false, width, left, pad, neg);
                break;
            }
            case 'u': {
                uint64_t v = (len_mod == 3) ? (uint64_t)va_arg(ap, size_t)
                           : (len_mod >= 1) ? (uint64_t)va_arg(ap, unsigned long long)
                                            : (uint64_t)va_arg(ap, unsigned int);
                fmt_uint(buf, size, &pos, v, 10, false, width, left, pad, false);
                break;
            }
            case 'x':
            case 'X': {
                uint64_t v = (len_mod == 3) ? (uint64_t)va_arg(ap, size_t)
                           : (len_mod >= 1) ? (uint64_t)va_arg(ap, unsigned long long)
                                            : (uint64_t)va_arg(ap, unsigned int);
                if (alt) {
                    emit_ch(buf, size, &pos, '0');
                    emit_ch(buf, size, &pos, spec);
                }
                fmt_uint(buf, size, &pos, v, 16, spec == 'X', width, left, pad, false);
                break;
            }
            case 'o': {
                uint64_t v = (len_mod >= 1) ? (uint64_t)va_arg(ap, unsigned long long)
                                            : (uint64_t)va_arg(ap, unsigned int);
                fmt_uint(buf, size, &pos, v, 8, false, width, left, pad, false);
                break;
            }
            case 'p': {
                uint64_t v = (uint64_t)va_arg(ap, void *);
                emit_ch(buf, size, &pos, '0');
                emit_ch(buf, size, &pos, 'x');
                fmt_uint(buf, size, &pos, v, 16, false, 16, false, '0', false);
                break;
            }
            default:
                emit_ch(buf, size, &pos, '%');
                emit_ch(buf, size, &pos, spec);
                break;
        }
    }

    if (size > 0) {
        buf[pos < size ? pos : size - 1] = '\0';
    }
    return (int)pos;
}

int snprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

int kvprintf(const char *fmt, va_list ap) {
    char buf[1024];
    int len = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (len < 0) return len;
    size_t out_len = (size_t)len < sizeof(buf) - 1 ? (size_t)len : sizeof(buf) - 1;
    console_write(buf, out_len);
    return (int)out_len;
}

int kprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = kvprintf(fmt, ap);
    va_end(ap);
    return r;
}
