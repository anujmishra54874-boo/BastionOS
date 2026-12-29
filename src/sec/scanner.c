#include <bastion/sec.h>
#include <bastion/net.h>
#include <bastion/string.h>

const char *scan_service_name(uint16_t port) {
    switch (port) {
        case 21:   return "ftp";
        case 22:   return "ssh";
        case 23:   return "telnet";
        case 25:   return "smtp";
        case 53:   return "dns";
        case 80:   return "http";
        case 110:  return "pop3";
        case 143:  return "imap";
        case 443:  return "https";
        case 445:  return "smb";
        case 3306: return "mysql";
        case 3389: return "rdp";
        case 5432: return "postgres";
        case 6379: return "redis";
        case 8080: return "http-alt";
        case 8443: return "https-alt";
        default:   return "unknown";
    }
}

int scan_tcp_range(uint32_t target_ip, uint16_t start_port, uint16_t end_port,
                   bool grab_banner, scan_port_result_t *results, int max_results) {
    if (start_port == 0) start_port = 1;
    if (end_port < start_port) end_port = start_port;
    int found = 0;

    for (uint32_t p = start_port; p <= end_port && found < max_results; p++) {
        uint16_t port = (uint16_t)p;
        int state = grab_banner ? -2 : tcp_syn_probe(target_ip, port, 180);

        if (grab_banner) {
            int conn = tcp_connect(target_ip, port, 200);
            if (conn >= 0) {
                scan_port_result_t *r = &results[found++];
                memset(r, 0, sizeof(*r));
                r->port = port;
                r->open = true;
                strlcpy(r->service, scan_service_name(port), sizeof(r->service));
                int n = tcp_recv(conn, r->banner, sizeof(r->banner) - 1, 150);
                if (n <= 0 && (port == 80 || port == 8080)) {
                    const char *probe = "HEAD / HTTP/1.0\r\nHost: target\r\n\r\n";
                    tcp_send(conn, probe, strlen(probe));
                    n = tcp_recv(conn, r->banner, sizeof(r->banner) - 1, 200);
                }
                if (n > 0) {
                    for (int k = 0; k < n; k++) {
                        if (r->banner[k] == '\r' || r->banner[k] == '\n') { r->banner[k] = '\0'; break; }
                        if (!isprint((uint8_t)r->banner[k])) r->banner[k] = '.';
                    }
                    r->banner[n] = '\0';
                }
                tcp_close(conn);
            }
        } else if (state == 1) {
            scan_port_result_t *r = &results[found++];
            memset(r, 0, sizeof(*r));
            r->port = port;
            r->open = true;
            strlcpy(r->service, scan_service_name(port), sizeof(r->service));
        }
    }
    return found;
}

int scan_arp_sweep(uint32_t base_ip, uint8_t host_start, uint8_t host_end,
                   uint32_t *found_ips, uint8_t found_macs[][6], int max_found) {
    uint8_t *b = (uint8_t *)&base_ip;
    int found = 0;
    for (int h = host_start; h <= host_end && found < max_found; h++) {
        uint8_t oct[4] = { b[0], b[1], b[2], (uint8_t)h };
        uint32_t ip;
        memcpy(&ip, oct, 4);
        uint8_t mac[6];
        if (arp_resolve(ip, mac, 80)) {
            found_ips[found] = ip;
            memcpy(found_macs[found], mac, 6);
            found++;
        }
    }
    return found;
}
