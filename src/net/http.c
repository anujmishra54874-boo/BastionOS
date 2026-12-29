#include <bastion/net.h>
#include <bastion/arch.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

int http_get(uint32_t ip, const char *host, uint16_t port, const char *path,
             char *resp_buf, size_t resp_cap, uint32_t timeout_ms) {
    if (!resp_buf || resp_cap < 2) return -EINVAL;
    int conn = tcp_connect(ip, port, timeout_ms);
    if (conn < 0) return conn;

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.0\r\n"
                        "Host: %s\r\n"
                        "User-Agent: BastionOS/%s\r\n"
                        "Connection: close\r\n\r\n",
                        path && *path ? path : "/",
                        host ? host : "localhost",
                        BASTION_VERSION_STR);
    if (tcp_send(conn, req, (size_t)rlen) < 0) {
        tcp_close(conn);
        return -EIO;
    }

    size_t total = 0;
    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    while (total + 1 < resp_cap && pit_uptime_ms() < deadline) {
        int n = tcp_recv(conn, resp_buf + total, resp_cap - 1 - total, 1500);
        if (n <= 0) break;
        total += (size_t)n;
    }
    resp_buf[total] = '\0';
    if (total == 0) {
        int cnt = 0;
        const tcp_conn_t *cs = tcp_get_conns(&cnt);
        kprintf("[HTTP-DBG] conn=%d state=%d rx_len=%zu\n",
                conn, (int)cs[conn].state, cs[conn].rx_len);
    }
    tcp_close(conn);
    return (int)total;
}
