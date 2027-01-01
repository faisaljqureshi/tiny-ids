#include "stage1_gate.h"

tinyids_s1_result_t tinyids_stage1_eval(const tinyids_flow_t *flow, const char **rule_out) {
    int32_t syn_pct = (flow->pkt_count > 0) ? ((int32_t)flow->syn_count * 100 / flow->pkt_count) : 0;

    /* Compute mean absolute quantized packet size across captured early sequence */
    int32_t seq_n = (flow->pkt_count < TINYIDS_SEQ_K) ? (int32_t)flow->pkt_count : TINYIDS_SEQ_K;
    int32_t abs_sz_sum = 0;
    for (int32_t i = 0; i < seq_n; i++) {
        int32_t sz = (int32_t)flow->sizes_q[i];
        abs_sz_sum += (sz < 0) ? -sz : sz;
    }
    int32_t avg_abs_sz = (seq_n > 0) ? (abs_sz_sum / seq_n) : 0;

    /* Pure-integer decision-tree gate (placeholder thresholds until emlearn export) */
    if (flow->host_ports_5s >= 10 || flow->host_syn_5s >= 25 ||
        (flow->pkt_count <= 12 && syn_pct >= 50) ||
        (flow->swarm_sources_5s >= 5 && (flow->host_syn_5s >= 4 || flow->host_ports_5s >= 3))) {
        if (rule_out) *rule_out = "host_ports_5s>=10 OR host_syn_5s>=25 OR short_syn_probe OR swarm_probe";
        return S1_ATTACK_FASTCATCH;
    }

    /*
     * Only fast-pass bulk/large flows (>=~410 B/pkt avg, i.e., avg_abs_sz>=35).
     * Small symmetric/periodic flows (like encrypted C2 beacons at ~128 B/pkt)
     * MUST escalate to Stage 2 even if they began with a normal 3-way TCP handshake.
     */
    if (flow->pkt_count >= 13 && syn_pct <= 20 && avg_abs_sz >= 35) {
        if (rule_out) *rule_out = "pkt_count>=13 AND syn_pct<=20 AND bulk_avg_sz>=35";
        return S1_BENIGN_FASTPASS;
    }

    if (rule_out) *rule_out = "escalate_small_or_ambiguous_flow";
    return S1_ESCALATE_STAGE2;
}
