#include <bastion/drivers.h>
#include <bastion/string.h>

#define CMOS_ADDR 0x70
#define CMOS_DATA 0x71

static uint8_t cmos_read(uint8_t reg) {
    outb(CMOS_ADDR, reg);
    return inb(CMOS_DATA);
}

static bool rtc_updating(void) {
    return (cmos_read(0x0A) & 0x80) != 0;
}

static uint8_t bcd_to_bin(uint8_t v) {
    return (uint8_t)((v & 0x0F) + ((v >> 4) * 10));
}

void rtc_read_utc(rtc_time_t *t) {
    uint8_t sec, min, hour, day, mon, year, regb;
    uint8_t lsec, lmin, lhour, lday, lmon, lyear;

    while (rtc_updating()) cpu_relax();
    sec  = cmos_read(0x00);
    min  = cmos_read(0x02);
    hour = cmos_read(0x04);
    day  = cmos_read(0x07);
    mon  = cmos_read(0x08);
    year = cmos_read(0x09);

    do {
        lsec = sec; lmin = min; lhour = hour;
        lday = day; lmon = mon; lyear = year;
        while (rtc_updating()) cpu_relax();
        sec  = cmos_read(0x00);
        min  = cmos_read(0x02);
        hour = cmos_read(0x04);
        day  = cmos_read(0x07);
        mon  = cmos_read(0x08);
        year = cmos_read(0x09);
    } while (sec != lsec || min != lmin || hour != lhour ||
             day != lday || mon != lmon || year != lyear);

    regb = cmos_read(0x0B);
    if (!(regb & 0x04)) {
        sec  = bcd_to_bin(sec);
        min  = bcd_to_bin(min);
        hour = (uint8_t)(bcd_to_bin(hour & 0x7F) | (hour & 0x80));
        day  = bcd_to_bin(day);
        mon  = bcd_to_bin(mon);
        year = bcd_to_bin(year);
    }
    if (!(regb & 0x02) && (hour & 0x80)) {
        hour = (uint8_t)(((hour & 0x7F) + 12) % 24);
    }

    t->second = sec;
    t->minute = min;
    t->hour   = hour;
    t->day    = day;
    t->month  = mon;
    t->year   = (uint16_t)(2000 + year);
}

static bool is_leap(uint16_t y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

uint64_t rtc_unix_epoch(void) {
    rtc_time_t t;
    rtc_read_utc(&t);
    static const uint16_t mdays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    uint64_t days = 0;
    for (uint16_t y = 1970; y < t.year; y++) {
        days += is_leap(y) ? 366 : 365;
    }
    for (uint8_t m = 1; m < t.month && m <= 12; m++) {
        days += mdays[m - 1];
        if (m == 2 && is_leap(t.year)) days++;
    }
    if (t.day > 0) days += (uint64_t)(t.day - 1);
    return days * 86400ULL + (uint64_t)t.hour * 3600ULL +
           (uint64_t)t.minute * 60ULL + (uint64_t)t.second;
}

void rtc_format_iso(const rtc_time_t *t, char *buf, size_t size) {
    snprintf(buf, size, "%04u-%02u-%02uT%02u:%02u:%02uZ",
             t->year, t->month, t->day, t->hour, t->minute, t->second);
}
