#ifndef TINYIDS_EXTRACTOR_H
#define TINYIDS_EXTRACTOR_H

#include <stdint.h>
#include <stddef.h>

#define TINYIDS_MAX_FLOWS 4096
#define TINYIDS_SEQ_K 20
#define TINYIDS_SNAPLEN 96
#define TINYIDS_WINDOW_US 5000000ULL
#define TINYIDS_IDLE_TIMEOUT_US 2000000ULL
#define TINYIDS_HOST_BUCKETS 1024

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t proto;
} tinyids_flow_key_t;

typedef struct {
    tinyids_flow_key_t key;
    uint32_t initiator_ip;
    uint16_t initiator_port;
    uint32_t responder_ip;
    uint16_t responder_port;
    uint64_t start_us;
    uint64_t last_us;
    uint16_t pkt_count;
    uint16_t syn_count;
    uint16_t ack_count;
    uint8_t tls_seen;
    uint8_t tls_ciphers;
    uint8_t tls_exts;
    uint8_t tls_sni_len;
    int8_t sizes_q[TINYIDS_SEQ_K];
    int8_t iats_q[TINYIDS_SEQ_K];
    uint16_t host_syn_5s;
    uint16_t host_ports_5s;
    uint16_t host_pkts_5s;
    uint16_t swarm_sources_5s;
    uint16_t swarm_ports_5s;
    uint8_t emitted;
} tinyids_flow_t;

typedef void (*tinyids_flow_cb)(const tinyids_flow_t *flow, void *user);

typedef struct tinyids_extractor tinyids_extractor_t;

tinyids_extractor_t *tinyids_extractor_create(tinyids_flow_cb cb, void *user);
void tinyids_extractor_destroy(tinyids_extractor_t *ext);
void tinyids_extractor_process_pkt(tinyids_extractor_t *ext, uint64_t ts_us, const uint8_t *data, uint32_t cap_len, uint32_t orig_len);
void tinyids_extractor_flush(tinyids_extractor_t *ext, uint64_t now_us, int force_all);
int tinyids_extractor_read_pcap(tinyids_extractor_t *ext, const char *path);
uint32_t tinyids_extractor_evictions(const tinyids_extractor_t *ext);

#ifdef USE_LIBPCAP
int tinyids_extractor_run_live(tinyids_extractor_t *ext, const char *iface);
#endif

#endif
