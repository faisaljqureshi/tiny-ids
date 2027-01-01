#include "policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TRACKED_IPS        1024U
#define TIER2_HIT_WINDOW_US    300000000ULL   /* 5 min repeat window */
#define TIER2_BLOCK_US         900000000ULL   /* 15 min auto-expire */
#define TIER3_BLOCK_US         1800000000ULL  /* 30 min auto-expire */

typedef struct {
    uint32_t ip;
    uint64_t first_hit_us;
    uint64_t blocked_until_us;
    uint16_t hits;
    uint8_t blocked;
    uint8_t in_use;
} ip_state_t;

static ip_state_t g_ips[MAX_TRACKED_IPS];

static uint32_t hash_ip(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}

static void format_ip(uint32_t ip, char *buf, size_t len) {
    snprintf(buf, len, "%u.%u.%u.%u",
             (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU);
}

static int is_allowlisted(uint32_t ip) {
    /* Protect loopback (127.0.0.1) and common gateway/management addresses (192.168.1.1, 10.0.0.1) */
    if (ip == 0x7F000001U || ip == 0xC0A80101U || ip == 0x0A000001U) {
        return 1;
    }
    return 0;
}

static ip_state_t *get_ip_state(uint32_t ip, uint64_t now_us) {
    uint32_t base = hash_ip(ip) & (MAX_TRACKED_IPS - 1U);
    ip_state_t *st = NULL;

    for (uint32_t probe = 0; probe < 16U; probe++) {
        uint32_t idx = (base + probe) & (MAX_TRACKED_IPS - 1U);
        ip_state_t *cand = &g_ips[idx];
        if (!cand->in_use || cand->ip == ip) {
            st = cand;
            break;
        }
    }
    if (!st) {
        st = &g_ips[base];
        memset(st, 0, sizeof(*st));
    }
    if (!st->in_use || st->ip != ip) {
        memset(st, 0, sizeof(*st));
        st->in_use = 1;
        st->ip = ip;
        st->first_hit_us = now_us;
    }

    /* Expire local block flag in sync with nftables timeout */
    if (st->blocked && now_us >= st->blocked_until_us) {
        st->blocked = 0;
        st->blocked_until_us = 0;
        st->hits = 0;
        st->first_hit_us = now_us;
    }

    /* Reset repeat-hit counter after quiet window */
    if (!st->blocked && (now_us < st->first_hit_us || (now_us - st->first_hit_us) > TIER2_HIT_WINDOW_US)) {
        st->hits = 0;
        st->first_hit_us = now_us;
    }
    return st;
}

static void nft_block_ip(const char *ip_str, int minutes) {
#ifdef USE_NFTABLES
    /* ip_str is strictly formatted from uint32_t octets (%u.%u.%u.%u) */
    char cmd[160];
    snprintf(cmd, sizeof(cmd), "nft add element inet tinyids blocklist { %s timeout %dm } 2>/dev/null", ip_str, minutes);
    (void)system(cmd);
#else
    (void)ip_str;
    (void)minutes;
#endif
}

void tinyids_policy_init(void) {
    memset(g_ips, 0, sizeof(g_ips));
}

tinyids_policy_action_t tinyids_policy_apply(const tinyids_flow_t *flow, const char *verdict, const char *reason) {
    char sip[20], dip[20];
    format_ip(flow->initiator_ip, sip, sizeof(sip));
    format_ip(flow->responder_ip, dip, sizeof(dip));

    uint64_t now_us = flow->last_us;
    ip_state_t *st = get_ip_state(flow->initiator_ip, now_us);
    if (st->hits < 65535U) st->hits++;

    /* Tier 3: Global swarm surge AND this specific host is actively participating */
    if (flow->swarm_sources_5s >= 5 && flow->swarm_ports_5s >= 5 &&
        (flow->host_syn_5s >= 4 || flow->host_ports_5s >= 3)) {
        if (!is_allowlisted(flow->initiator_ip) && !st->blocked) {
            st->blocked = 1;
            st->blocked_until_us = now_us + TIER3_BLOCK_US;
            nft_block_ip(sip, 30);
            printf("[TIER3_AUTOBLOCK] %s -> %s:%u | %s | %s\n", sip, dip, flow->responder_port, verdict, reason);
            return POLICY_TIER3_SWARM_BLOCK;
        }
    }

    /* Tier 2: Repeated high-confidence hits within repeat window -> temporary auto-expiring block */
    if (st->hits >= 3) {
        if (!is_allowlisted(flow->initiator_ip) && !st->blocked) {
            st->blocked = 1;
            st->blocked_until_us = now_us + TIER2_BLOCK_US;
            nft_block_ip(sip, 15);
            printf("[TIER2_BLOCK]     %s -> %s:%u | %s | hits=%u, %s\n", sip, dip, flow->responder_port, verdict, st->hits, reason);
            return POLICY_TIER2_BLOCK;
        }
    }

    printf("[TIER1_ALERT]     %s -> %s:%u | %s | %s\n", sip, dip, flow->responder_port, verdict, reason);
    return POLICY_TIER1_ALERT;
}
