#include "tinyids_extractor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef USE_LIBPCAP
#include <pcap/pcap.h>
#include <signal.h>
static pcap_t *g_live_handle = NULL;
static void on_live_sig(int sig) {
    (void)sig;
    if (g_live_handle) pcap_breakloop(g_live_handle);
}
#endif

typedef struct flow_node {
    tinyids_flow_t flow;
    int prev;
    int next;
    uint8_t in_use;
} flow_node_t;

typedef struct {
    uint32_t ip;
    uint64_t window_start_us;
    uint16_t syn_count;
    uint16_t pkt_count;
    uint32_t port_bitmap[2]; /* compact 64-bucket port hash for unique port estimate */
    uint8_t in_use;
} host_bucket_t;

struct tinyids_extractor {
    flow_node_t nodes[TINYIDS_MAX_FLOWS];
    int head;
    int tail;
    int count;
    uint32_t evictions;
    host_bucket_t hosts[TINYIDS_HOST_BUCKETS];
    uint64_t swarm_window_start_us;
    uint16_t swarm_sources_5s;
    uint16_t swarm_ports_5s;
    uint32_t swarm_port_bitmap[2];
    tinyids_flow_cb cb;
    void *user;
};

static uint16_t read_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t read_be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint32_t read_le32(const uint8_t *p) { return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0]; }

/* Integer-only quantized signed packet size [-127..127] */
static int8_t quantize_signed_size(uint32_t wire_len, int from_initiator) {
    int32_t mag = (int32_t)((wire_len * 127U) / 1500U);
    if (mag < 1) mag = 1;
    if (mag > 127) mag = 127;
    return (int8_t)(from_initiator ? mag : -mag);
}

/* Integer-only log2-based IAT quantization [0..127] covering ~10us .. 5s */
static int8_t quantize_log_iat(uint64_t iat_us) {
    if (iat_us <= 16ULL) return 0;
    if (iat_us >= 5000000ULL) return 127;
    int bit = 0;
    uint64_t v = iat_us >> 4;
    while (v > 0 && bit < 20) {
        v >>= 1;
        bit++;
    }
    int32_t q = (bit * 127) / 19;
    if (q > 127) q = 127;
    return (int8_t)q;
}

static uint16_t popcount64(uint32_t a, uint32_t b) {
    uint16_t c = 0;
    while (a) { a &= (a - 1); c++; }
    while (b) { b &= (b - 1); c++; }
    return c;
}

static tinyids_flow_key_t make_canon_key(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, uint8_t proto) {
    tinyids_flow_key_t k;
    if (sip < dip || (sip == dip && sp <= dp)) {
        k.src_ip = sip; k.dst_ip = dip; k.src_port = sp; k.dst_port = dp;
    } else {
        k.src_ip = dip; k.dst_ip = sip; k.src_port = dp; k.dst_port = sp;
    }
    k.proto = proto;
    return k;
}

static int keys_equal(const tinyids_flow_key_t *a, const tinyids_flow_key_t *b) {
    return a->src_ip == b->src_ip && a->dst_ip == b->dst_ip &&
           a->src_port == b->src_port && a->dst_port == b->dst_port && a->proto == b->proto;
}

static void lru_move_to_front(tinyids_extractor_t *ext, int idx) {
    if (ext->head == idx) return;
    int p = ext->nodes[idx].prev;
    int n = ext->nodes[idx].next;
    if (p != -1) ext->nodes[p].next = n;
    if (n != -1) ext->nodes[n].prev = p;
    if (ext->tail == idx) ext->tail = p;
    ext->nodes[idx].prev = -1;
    ext->nodes[idx].next = ext->head;
    if (ext->head != -1) ext->nodes[ext->head].prev = idx;
    ext->head = idx;
    if (ext->tail == -1) ext->tail = idx;
}

static void update_host_swarm(tinyids_extractor_t *ext, uint64_t ts_us, uint32_t sip, uint16_t dport, int is_syn,
                              uint16_t *h_syn, uint16_t *h_ports, uint16_t *h_pkts) {
    uint32_t idx = (sip * 2654435761U) % TINYIDS_HOST_BUCKETS;
    host_bucket_t *hb = &ext->hosts[idx];
    if (!hb->in_use || hb->ip != sip || (ts_us - hb->window_start_us) > TINYIDS_WINDOW_US) {
        hb->ip = sip;
        hb->window_start_us = ts_us;
        hb->syn_count = 0;
        hb->pkt_count = 0;
        hb->port_bitmap[0] = 0;
        hb->port_bitmap[1] = 0;
        hb->in_use = 1;
    }
    hb->pkt_count++;
    if (is_syn) hb->syn_count++;
    uint32_t pb = dport & 63U;
    hb->port_bitmap[pb >> 5] |= (1U << (pb & 31U));

    if ((ts_us - ext->swarm_window_start_us) > TINYIDS_WINDOW_US) {
        ext->swarm_window_start_us = ts_us;
        ext->swarm_sources_5s = 0;
        ext->swarm_ports_5s = 0;
        ext->swarm_port_bitmap[0] = 0;
        ext->swarm_port_bitmap[1] = 0;
    }
    if (is_syn) {
        if (hb->syn_count == 2) ext->swarm_sources_5s++;
        ext->swarm_port_bitmap[pb >> 5] |= (1U << (pb & 31U));
        ext->swarm_ports_5s = popcount64(ext->swarm_port_bitmap[0], ext->swarm_port_bitmap[1]);
    }

    *h_syn = hb->syn_count;
    *h_pkts = hb->pkt_count;
    *h_ports = popcount64(hb->port_bitmap[0], hb->port_bitmap[1]);
}

static void parse_tls_ch(const uint8_t *p, uint32_t len, tinyids_flow_t *f) {
    if (len < 44 || p[0] != 0x16 || p[5] != 0x01) return;
    f->tls_seen = 1;
    uint32_t pos = 5 + 4 + 2 + 32;
    if (pos >= len) return;
    uint8_t sid_len = p[pos];
    pos += 1U + sid_len;
    if (pos + 2 > len) return;
    uint16_t cipher_bytes = read_be16(p + pos);
    f->tls_ciphers = (uint8_t)((cipher_bytes / 2U) > 255U ? 255U : (cipher_bytes / 2U));
    pos += 2U + cipher_bytes;
    if (pos >= len) return;
    uint8_t comp_len = p[pos];
    pos += 1U + comp_len;
    if (pos + 2 > len) return;
    uint16_t ext_len = read_be16(p + pos);
    pos += 2U;
    uint32_t end = pos + ext_len;
    if (end > len) end = len;
    uint8_t exts = 0;
    while (pos + 4 <= end) {
        uint16_t et = read_be16(p + pos);
        uint16_t el = read_be16(p + pos + 2);
        pos += 4U;
        if (exts < 255) exts++;
        if (et == 0x0000 && pos + 5 <= len) {
            uint16_t snil = read_be16(p + pos + 3);
            f->tls_sni_len = (uint8_t)(snil > 255U ? 255U : snil);
        }
        pos += el;
    }
    f->tls_exts = exts;
}

tinyids_extractor_t *tinyids_extractor_create(tinyids_flow_cb cb, void *user) {
    tinyids_extractor_t *ext = (tinyids_extractor_t *)calloc(1, sizeof(tinyids_extractor_t));
    if (!ext) return NULL;
    ext->head = -1;
    ext->tail = -1;
    ext->cb = cb;
    ext->user = user;
    for (int i = 0; i < TINYIDS_MAX_FLOWS; i++) {
        ext->nodes[i].prev = -1;
        ext->nodes[i].next = -1;
    }
    return ext;
}

void tinyids_extractor_destroy(tinyids_extractor_t *ext) {
    free(ext);
}

uint32_t tinyids_extractor_evictions(const tinyids_extractor_t *ext) {
    return ext ? ext->evictions : 0;
}

void tinyids_extractor_process_pkt(tinyids_extractor_t *ext, uint64_t ts_us, const uint8_t *data, uint32_t cap_len, uint32_t orig_len) {
    if (!ext || !data || cap_len < 34) return;
    if (cap_len > TINYIDS_SNAPLEN) cap_len = TINYIDS_SNAPLEN;
    if (read_be16(data + 12) != 0x0800) return;

    uint8_t ihl = (uint8_t)((data[14] & 0x0F) * 4);
    uint8_t proto = data[14 + 9];
    if ((proto != 6 && proto != 17) || cap_len < (uint32_t)(14 + ihl + 8)) return;

    uint32_t sip = read_be32(data + 14 + 12);
    uint32_t dip = read_be32(data + 14 + 16);
    uint32_t l4 = 14U + ihl;
    uint16_t sp = read_be16(data + l4);
    uint16_t dp = read_be16(data + l4 + 2);
    uint8_t flags = (proto == 6 && cap_len >= l4 + 14U) ? data[l4 + 13U] : 0;
    int is_syn = (proto == 6) && (flags & 0x02) && !(flags & 0x10);
    int is_ack = (proto == 6) && (flags & 0x10);

    uint16_t h_syn = 0, h_ports = 0, h_pkts = 0;
    update_host_swarm(ext, ts_us, sip, dp, is_syn, &h_syn, &h_ports, &h_pkts);

    tinyids_flow_key_t key = make_canon_key(sip, dip, sp, dp, proto);
    int found = -1;
    int free_idx = -1;
    for (int i = 0; i < TINYIDS_MAX_FLOWS; i++) {
        if (!ext->nodes[i].in_use) {
            if (free_idx == -1) free_idx = i;
        } else if (keys_equal(&ext->nodes[i].flow.key, &key)) {
            found = i;
            break;
        }
    }

    if (found == -1) {
        if (free_idx != -1) {
            found = free_idx;
            ext->count++;
        } else {
            found = ext->tail;
            ext->evictions++;
            if (ext->nodes[found].in_use && !ext->nodes[found].flow.emitted && ext->cb) {
                ext->nodes[found].flow.emitted = 1;
                ext->cb(&ext->nodes[found].flow, ext->user);
            }
        }
        memset(&ext->nodes[found].flow, 0, sizeof(tinyids_flow_t));
        ext->nodes[found].in_use = 1;
        tinyids_flow_t *nf = &ext->nodes[found].flow;
        nf->key = key;
        nf->initiator_ip = sip;
        nf->initiator_port = sp;
        nf->responder_ip = dip;
        nf->responder_port = dp;
        nf->start_us = ts_us;
        nf->last_us = ts_us;
    }

    lru_move_to_front(ext, found);
    tinyids_flow_t *f = &ext->nodes[found].flow;
    uint64_t iat_us = (f->pkt_count == 0 || ts_us < f->last_us) ? 0 : (ts_us - f->last_us);
    f->last_us = ts_us;
    if (f->pkt_count < TINYIDS_SEQ_K) {
        int from_init = (sip == f->initiator_ip && sp == f->initiator_port);
        f->sizes_q[f->pkt_count] = quantize_signed_size(orig_len, from_init);
        f->iats_q[f->pkt_count] = quantize_log_iat(iat_us);
    }
    f->pkt_count++;
    if (is_syn) f->syn_count++;
    if (is_ack) f->ack_count++;
    if (h_syn > f->host_syn_5s) f->host_syn_5s = h_syn;
    if (h_ports > f->host_ports_5s) f->host_ports_5s = h_ports;
    if (h_pkts > f->host_pkts_5s) f->host_pkts_5s = h_pkts;
    if (ext->swarm_sources_5s > f->swarm_sources_5s) f->swarm_sources_5s = ext->swarm_sources_5s;
    if (ext->swarm_ports_5s > f->swarm_ports_5s) f->swarm_ports_5s = ext->swarm_ports_5s;

    if (proto == 6 && cap_len > l4 + 20U) {
        uint8_t tcp_hlen = (uint8_t)(((data[l4 + 12U] >> 4) & 0x0F) * 4);
        uint32_t tls_off = l4 + tcp_hlen;
        if (tls_off < cap_len) {
            parse_tls_ch(data + tls_off, cap_len - tls_off, f);
        }
    }

    if (!f->emitted && f->pkt_count >= TINYIDS_SEQ_K && ext->cb) {
        f->emitted = 1;
        ext->cb(f, ext->user);
    }
}

void tinyids_extractor_flush(tinyids_extractor_t *ext, uint64_t now_us, int force_all) {
    if (!ext || !ext->cb) return;
    for (int i = 0; i < TINYIDS_MAX_FLOWS; i++) {
        if (ext->nodes[i].in_use && !ext->nodes[i].flow.emitted) {
            if (force_all || (now_us >= ext->nodes[i].flow.last_us &&
                              (now_us - ext->nodes[i].flow.last_us) >= TINYIDS_IDLE_TIMEOUT_US)) {
                ext->nodes[i].flow.emitted = 1;
                ext->cb(&ext->nodes[i].flow, ext->user);
            }
        }
    }
}

int tinyids_extractor_read_pcap(tinyids_extractor_t *ext, const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    uint8_t ghdr[24];
    if (fread(ghdr, 1, 24, fp) != 24) { fclose(fp); return -1; }
    uint32_t magic = read_le32(ghdr);
    int le = (magic == 0xA1B2C3D4U);
    uint8_t phdr[16];
    uint8_t buf[TINYIDS_SNAPLEN];
    uint64_t last_ts = 0;
    while (fread(phdr, 1, 16, fp) == 16) {
        uint32_t sec = le ? read_le32(phdr) : read_be32(phdr);
        uint32_t usec = le ? read_le32(phdr + 4) : read_be32(phdr + 4);
        uint32_t incl_len = le ? read_le32(phdr + 8) : read_be32(phdr + 8);
        uint32_t orig_len = le ? read_le32(phdr + 12) : read_be32(phdr + 12);
        uint32_t to_read = incl_len < TINYIDS_SNAPLEN ? incl_len : TINYIDS_SNAPLEN;
        if (fread(buf, 1, to_read, fp) != to_read) break;
        if (incl_len > to_read) fseek(fp, (long)(incl_len - to_read), SEEK_CUR);
        last_ts = (uint64_t)sec * 1000000ULL + (uint64_t)usec;
        tinyids_extractor_process_pkt(ext, last_ts, buf, to_read, orig_len);
    }
    tinyids_extractor_flush(ext, last_ts, 1);
    fclose(fp);
    return 0;
}

#ifdef USE_LIBPCAP
static void libpcap_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
    tinyids_extractor_t *ext = (tinyids_extractor_t *)user;
    uint64_t ts_us = (uint64_t)h->ts.tv_sec * 1000000ULL + (uint64_t)h->ts.tv_usec;
    tinyids_extractor_process_pkt(ext, ts_us, bytes, h->caplen, h->len);
}

int tinyids_extractor_run_live(tinyids_extractor_t *ext, const char *iface) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(iface, TINYIDS_SNAPLEN, 1, 100, errbuf);
    if (!handle) {
        fprintf(stderr, "pcap_open_live(%s) failed: %s\n", iface, errbuf);
        return -1;
    }
    g_live_handle = handle;
    signal(SIGINT, on_live_sig);
    signal(SIGTERM, on_live_sig);
    pcap_loop(handle, -1, libpcap_cb, (u_char *)ext);
    g_live_handle = NULL;
    tinyids_extractor_flush(ext, 0, 1);
    pcap_close(handle);
    return 0;
}
#endif
