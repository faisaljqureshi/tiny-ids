#include "policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TRACKED_IPS 1024

typedef struct {
    uint32_t ip;
    uint16_t hits;
    uint8_t blocked;
} ip_state_t;

static ip_state_t g_ips[MAX_TRACKED_IPS];

static void format_ip(uint32_t ip, char *buf, size_t len) {
    snprintf(buf, len, "%u.%u.%u.%u",
             (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU);
}

static int is_allowlisted(uint32_t ip) {
    /* Protect gateway 192.168.1.1 and loopback 127.0.0.1 */
    return ip == 0xC0A80101U || ip == 0x7F000001U;
}

static ip_state_t *get_ip_state(uint32_t ip) {
    uint32_t idx = (ip * 2654435761U) % MAX_TRACKED_IPS;
    g_ips[idx].ip = ip;
    return &g_ips[idx];
}

static void nft_block_ip(const char *ip_str, int minutes) {
#ifdef USE_NFTABLES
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

    ip_state_t *st = get_ip_state(flow->initiator_ip);
    st->hits++;

    if (flow->swarm_sources_5s >= 5 && flow->swarm_ports_5s >= 5 &&
        (flow->host_syn_5s >= 5 || flow->host_ports_5s >= 4)) {
        if (!is_allowlisted(flow->initiator_ip) && !st->blocked) {
            st->blocked = 1;
            nft_block_ip(sip, 30);
            printf("[TIER3_AUTOBLOCK] %s -> %s:%u | %s | %s\n", sip, dip, flow->responder_port, verdict, reason);
            return POLICY_TIER3_SWARM_BLOCK;
        }
    }

    if (st->hits >= 3) {
        if (!is_allowlisted(flow->initiator_ip) && !st->blocked) {
            st->blocked = 1;
            nft_block_ip(sip, 15);
            printf("[TIER2_BLOCK]     %s -> %s:%u | %s | hits=%u, %s\n", sip, dip, flow->responder_port, verdict, st->hits, reason);
            return POLICY_TIER2_BLOCK;
        }
    }

    printf("[TIER1_ALERT]     %s -> %s:%u | %s | %s\n", sip, dip, flow->responder_port, verdict, reason);
    return POLICY_TIER1_ALERT;
}
