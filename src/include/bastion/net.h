#ifndef BASTION_NET_H
#define BASTION_NET_H

#include <bastion/types.h>

#define ETH_ALEN      6
#define ETH_HDR_LEN   14
#define ETH_MAX_FRAME 1518
#define ETH_TYPE_ARP  0x0806
#define ETH_TYPE_IPV4 0x0800

#define IP_PROTO_ICMP 1
#define IP_PROTO_TCP  6
#define IP_PROTO_UDP  17

#define TCP_FLAG_FIN  0x01
#define TCP_FLAG_SYN  0x02
#define TCP_FLAG_RST  0x04
#define TCP_FLAG_PSH  0x08
#define TCP_FLAG_ACK  0x10
#define TCP_FLAG_URG  0x20

typedef struct PACKED {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t ethertype;
} eth_hdr_t;

typedef struct PACKED {
    uint16_t htype;
    uint16_t ptype;
    uint8_t  hlen;
    uint8_t  plen;
    uint16_t oper;
    uint8_t  sha[6];
    uint32_t spa;
    uint8_t  tha[6];
    uint32_t tpa;
} arp_hdr_t;

typedef struct PACKED {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} ipv4_hdr_t;

typedef struct PACKED {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} icmp_hdr_t;

typedef struct PACKED {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t len;
    uint16_t checksum;
} udp_hdr_t;

typedef struct PACKED {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_off;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
} tcp_hdr_t;

/* Network interface config (IPs in network byte order!) */
typedef struct {
    char     name[16];
    uint8_t  mac[6];
    uint32_t ip;
    uint32_t netmask;
    uint32_t gateway;
    uint32_t dns;
    bool     up;
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t fw_dropped;
    uint64_t ids_alerts;
} netif_t;

/* Parsed packet metadata passed to firewall/IDS/sniffer */
typedef struct {
    bool     outbound;
    uint16_t ethertype;
    uint8_t  ip_proto;
    uint8_t  ip_ihl;
    uint8_t  ip_ttl;
    uint16_t ip_frag;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  tcp_flags;
    const uint8_t *payload;
    size_t   payload_len;
    const uint8_t *frame;
    size_t   frame_len;
} pkt_meta_t;

/* IP helpers */
uint32_t ip_parse(const char *str);
void     ip_format(uint32_t ip_net, char *buf, size_t cap);
void     mac_format(const uint8_t mac[6], char *buf, size_t cap);

/* Core net stack */
void     net_init(void);
netif_t *net_default_if(void);
void     net_poll(void);
void     net_rx_frame(const uint8_t *frame, size_t len);
int      net_tx_eth(const uint8_t dst_mac[6], uint16_t ethertype, const void *payload, size_t len);

/* ARP */
#define ARP_MAX_ENTRIES 32
typedef struct {
    uint32_t ip;
    uint8_t  mac[6];
    uint64_t last_seen_ms;
    bool     valid;
} arp_entry_t;

void arp_init(void);
void arp_rx(const uint8_t *pkt, size_t len, const uint8_t src_mac[6]);
bool arp_lookup(uint32_t ip, uint8_t mac_out[6]);
void arp_send_request(uint32_t target_ip);
bool arp_resolve(uint32_t ip, uint8_t mac_out[6], uint32_t timeout_ms);
const arp_entry_t *arp_table(int *count_out);

/* IPv4 */
uint32_t ipv4_next_hop(uint32_t dst_ip);
void     ipv4_rx(const uint8_t *pkt, size_t len, const pkt_meta_t *meta);
int      ipv4_tx(uint32_t dst_ip, uint8_t proto, const void *payload, size_t len);

/* ICMP */
typedef struct {
    bool     replied;
    uint32_t from_ip;
    uint16_t seq;
    uint8_t  ttl;
    uint32_t rtt_ms;
} ping_result_t;

void icmp_rx(const uint8_t *pkt, size_t len, uint32_t src_ip, uint32_t dst_ip, uint8_t ttl);
bool icmp_ping(uint32_t dst_ip, uint16_t seq, uint32_t timeout_ms, ping_result_t *res);

/* UDP */
typedef void (*udp_rx_cb)(uint32_t src_ip, uint16_t src_port, uint16_t dst_port,
                          const uint8_t *data, size_t len);
void udp_init(void);
int  udp_bind(uint16_t port, udp_rx_cb cb);
void udp_unbind(uint16_t port);
void udp_rx(const uint8_t *pkt, size_t len, uint32_t src_ip, uint32_t dst_ip);
int  udp_tx(uint32_t dst_ip, uint16_t src_port, uint16_t dst_port, const void *data, size_t len);

/* DNS */
bool dns_resolve(const char *hostname, uint32_t *ip_out, uint32_t timeout_ms);

/* TCP */
#define TCP_MAX_CONNS 8
typedef enum {
    TCP_CLOSED = 0,
    TCP_SYN_SENT,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT,
    TCP_CLOSE_WAIT,
    TCP_RST_RECV
} tcp_state_t;

typedef struct {
    bool        used;
    tcp_state_t state;
    uint32_t    remote_ip;
    uint16_t    local_port;
    uint16_t    remote_port;
    uint32_t    snd_nxt;
    uint32_t    rcv_nxt;
    uint8_t     rx_buf[8192];
    size_t      rx_len;
    uint64_t    last_activity_ms;
} tcp_conn_t;

void tcp_init(void);
void tcp_rx(const uint8_t *pkt, size_t len, uint32_t src_ip, uint32_t dst_ip);
int  tcp_connect(uint32_t dst_ip, uint16_t dst_port, uint32_t timeout_ms);
int  tcp_syn_probe(uint32_t dst_ip, uint16_t dst_port, uint32_t timeout_ms); /* 1=open, 0=closed, -1=filtered */
int  tcp_send(int conn_id, const void *data, size_t len);
int  tcp_recv(int conn_id, void *buf, size_t cap, uint32_t timeout_ms);
void tcp_close(int conn_id);
const tcp_conn_t *tcp_get_conns(int *count_out);

/* HTTP */
int http_get(uint32_t ip, const char *host, uint16_t port, const char *path,
             char *resp_buf, size_t resp_cap, uint32_t timeout_ms);
int http_post_json(uint32_t ip, const char *host, uint16_t port, const char *path,
                   const char *bearer_key, const char *json_body,
                   char *resp_buf, size_t resp_cap, uint32_t timeout_ms);

/* Free LLM API Client (Bridge / Gemini / Groq / OpenRouter / Ollama / OpenAI-compatible) */
typedef enum {
    LLM_MODE_BRIDGE = 0,
    LLM_MODE_OLLAMA = 1,
    LLM_MODE_OPENAI = 2,
    LLM_MODE_CUSTOM = 3
} llm_mode_t;

typedef struct {
    llm_mode_t mode;
    uint32_t   ip;
    char       host[64];
    uint16_t   port;
    char       path[64];
    char       model[48];
    bool       has_key;
    uint32_t   last_latency_ms;
    bool       last_ok;
    uint32_t   total_requests;
    char       last_error[64];
} llm_config_t;

void llm_init(void);
void llm_set_mode(llm_mode_t mode);
void llm_set_custom(uint32_t ip, const char *host, uint16_t port, const char *path, const char *model);
void llm_set_model(const char *model);
void llm_set_api_key(const char *key);
void llm_clear_api_key(void);
void llm_get_status(llm_config_t *out);
const char *llm_mode_name(llm_mode_t mode);
int  llm_ask(const char *prompt, bool include_sys_ctx, char *reply_out, size_t reply_cap);
bool llm_selftest(bool verbose);

#endif /* BASTION_NET_H */
