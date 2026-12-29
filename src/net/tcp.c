#include <bastion/net.h>
#include <bastion/arch.h>
#include <bastion/crypto.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static tcp_conn_t g_conns[TCP_MAX_CONNS];

void tcp_init(void) {
    memset(g_conns, 0, sizeof(g_conns));
}

static int tcp_send_seg(const tcp_conn_t *c, uint8_t flags, const void *data, size_t len) {
    netif_t *nif = net_default_if();
    if (!nif || len > 1400) return -EINVAL;

    uint8_t buf[1460];
    tcp_hdr_t *th = (tcp_hdr_t *)buf;
    th->src_port = htons(c->local_port);
    th->dst_port = htons(c->remote_port);
    th->seq      = htonl(c->snd_nxt);
    th->ack      = htonl(c->rcv_nxt);
    th->data_off = (5 << 4); /* 20 bytes */
    th->flags    = flags;
    th->window   = htons(8192);
    th->checksum = 0;
    th->urg_ptr  = 0;

    if (len > 0 && data) {
        memcpy(buf + sizeof(tcp_hdr_t), data, len);
    }
    uint16_t tot = (uint16_t)(sizeof(tcp_hdr_t) + len);
    th->checksum = htons(inet_pseudo_checksum(nif->ip, c->remote_ip, IP_PROTO_TCP, buf, tot));
    return ipv4_tx(c->remote_ip, IP_PROTO_TCP, buf, tot);
}

void tcp_rx(const uint8_t *pkt, size_t len, uint32_t src_ip, uint32_t dst_ip) {
    (void)dst_ip;
    if (len < sizeof(tcp_hdr_t)) return;
    const tcp_hdr_t *th = (const tcp_hdr_t *)pkt;
    uint8_t doff = (uint8_t)(((th->data_off >> 4) & 0x0F) * 4);
    if (doff < 20 || doff > len) return;

    uint16_t sp = ntohs(th->src_port);
    uint16_t dp = ntohs(th->dst_port);
    uint32_t seq = ntohl(th->seq);
    uint8_t flags = th->flags;
    const uint8_t *data = pkt + doff;
    size_t dlen = len - doff;

    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        tcp_conn_t *c = &g_conns[i];
        if (!c->used || c->local_port != dp || c->remote_port != sp || c->remote_ip != src_ip) {
            continue;
        }
        c->last_activity_ms = pit_uptime_ms();

        if (flags & TCP_FLAG_RST) {
            c->state = TCP_RST_RECV;
            return;
        }

        if (c->state == TCP_SYN_SENT) {
            if ((flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
                c->rcv_nxt = seq + 1;
                c->state = TCP_ESTABLISHED;
                tcp_send_seg(c, TCP_FLAG_ACK, NULL, 0);
            }
            return;
        }

        if (c->state == TCP_ESTABLISHED || c->state == TCP_FIN_WAIT) {
            if (dlen > 0) {
                size_t space = sizeof(c->rx_buf) - c->rx_len;
                size_t copy = MIN(dlen, space);
                if (copy > 0) {
                    memcpy(c->rx_buf + c->rx_len, data, copy);
                    c->rx_len += copy;
                    c->rcv_nxt = seq + (uint32_t)copy;
                }
                tcp_send_seg(c, TCP_FLAG_ACK, NULL, 0);
            }
            if (flags & TCP_FLAG_FIN) {
                c->rcv_nxt = seq + (uint32_t)dlen + 1;
                c->state = TCP_CLOSE_WAIT;
                tcp_send_seg(c, TCP_FLAG_ACK, NULL, 0);
            }
            return;
        }
    }
}

static int alloc_conn(uint32_t dst_ip, uint16_t dst_port) {
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        if (!g_conns[i].used) {
            tcp_conn_t *c = &g_conns[i];
            memset(c, 0, sizeof(*c));
            c->used = true;
            c->state = TCP_SYN_SENT;
            c->remote_ip = dst_ip;
            c->remote_port = dst_port;
            c->local_port = (uint16_t)(40000 + (csprng_u64() % 20000));
            c->snd_nxt = (uint32_t)csprng_u64();
            c->rcv_nxt = 0;
            c->last_activity_ms = pit_uptime_ms();
            return i;
        }
    }
    return -ENOSPC;
}

int tcp_connect(uint32_t dst_ip, uint16_t dst_port, uint32_t timeout_ms) {
    int id = alloc_conn(dst_ip, dst_port);
    if (id < 0) return id;
    tcp_conn_t *c = &g_conns[id];

    if (tcp_send_seg(c, TCP_FLAG_SYN, NULL, 0) < 0) {
        c->used = false;
        return -EIO;
    }
    c->snd_nxt++; /* SYN consumes 1 sequence number */

    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    while (pit_uptime_ms() < deadline) {
        net_poll();
        if (c->state == TCP_ESTABLISHED) return id;
        if (c->state == TCP_RST_RECV) {
            c->used = false;
            return -ECONNREFUSED;
        }
        pit_sleep_ms(2);
    }
    c->used = false;
    return -ETIMEDOUT;
}

/* Stealth SYN probe: returns 1=OPEN, 0=CLOSED (RST), -1=FILTERED/TIMEOUT */
int tcp_syn_probe(uint32_t dst_ip, uint16_t dst_port, uint32_t timeout_ms) {
    int id = alloc_conn(dst_ip, dst_port);
    if (id < 0) return -1;
    tcp_conn_t *c = &g_conns[id];

    if (tcp_send_seg(c, TCP_FLAG_SYN, NULL, 0) < 0) {
        c->used = false;
        return -1;
    }
    c->snd_nxt++;

    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    while (pit_uptime_ms() < deadline) {
        net_poll();
        if (c->state == TCP_ESTABLISHED) {
            /* Politely reset/close */
            tcp_send_seg(c, TCP_FLAG_RST | TCP_FLAG_ACK, NULL, 0);
            c->used = false;
            return 1;
        }
        if (c->state == TCP_RST_RECV) {
            c->used = false;
            return 0;
        }
        pit_sleep_ms(1);
    }
    c->used = false;
    return -1;
}

int tcp_send(int conn_id, const void *data, size_t len) {
    if (conn_id < 0 || conn_id >= TCP_MAX_CONNS) return -EINVAL;
    tcp_conn_t *c = &g_conns[conn_id];
    if (!c->used || c->state != TCP_ESTABLISHED) return -EBADF;

    const uint8_t *p = (const uint8_t *)data;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = MIN(len - sent, (size_t)1200);
        int rc = tcp_send_seg(c, TCP_FLAG_PSH | TCP_FLAG_ACK, p + sent, chunk);
        if (rc < 0) return rc;
        c->snd_nxt += (uint32_t)chunk;
        sent += chunk;
    }
    return (int)sent;
}

int tcp_recv(int conn_id, void *buf, size_t cap, uint32_t timeout_ms) {
    if (conn_id < 0 || conn_id >= TCP_MAX_CONNS) return -EINVAL;
    tcp_conn_t *c = &g_conns[conn_id];
    if (!c->used) return -EBADF;

    uint64_t deadline = pit_uptime_ms() + timeout_ms;
    while (pit_uptime_ms() < deadline) {
        net_poll();
        if (c->rx_len > 0) {
            size_t n = MIN(c->rx_len, cap);
            memcpy(buf, c->rx_buf, n);
            memmove(c->rx_buf, c->rx_buf + n, c->rx_len - n);
            c->rx_len -= n;
            return (int)n;
        }
        if (c->state == TCP_CLOSE_WAIT || c->state == TCP_RST_RECV) {
            return 0;
        }
        pit_sleep_ms(2);
    }
    return 0;
}

void tcp_close(int conn_id) {
    if (conn_id < 0 || conn_id >= TCP_MAX_CONNS) return;
    tcp_conn_t *c = &g_conns[conn_id];
    if (!c->used) return;
    if (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT) {
        tcp_send_seg(c, TCP_FLAG_FIN | TCP_FLAG_ACK, NULL, 0);
        c->snd_nxt++;
    }
    c->state = TCP_CLOSED;
    c->used = false;
}

const tcp_conn_t *tcp_get_conns(int *count_out) {
    if (count_out) *count_out = TCP_MAX_CONNS;
    return g_conns;
}
