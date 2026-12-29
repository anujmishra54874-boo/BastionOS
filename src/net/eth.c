#include <bastion/net.h>
#include <bastion/string.h>

/* Ethernet II helper module (frame format utilities) */
bool eth_is_broadcast(const uint8_t mac[6]) {
    for (int i = 0; i < 6; i++) {
        if (mac[i] != 0xFF) return false;
    }
    return true;
}

bool eth_mac_equal(const uint8_t a[6], const uint8_t b[6]) {
    return memcmp(a, b, 6) == 0;
}
