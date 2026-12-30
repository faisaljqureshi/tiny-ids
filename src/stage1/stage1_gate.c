#include "stage1_gate.h"

tinyids_s1_result_t tinyids_stage1_eval(const tinyids_flow_t *flow, const char **rule_out) {
    int32_t syn_pct = (flow->pkt_count > 0) ? ((int32_t)flow->syn_count * 100 / flow->pkt_count) : 0;

    /* Pure-integer decision-tree gate (placeholder thresholds until emlearn export) */
    if (flow->host_ports_5s >= 10 || flow->host_syn_5s >= 25 || (flow->pkt_count <= 12 && syn_pct >= 50)) {
        if (rule_out) *rule_out = "host_ports_5s>=10 OR host_syn_5s>=25 OR short_syn_probe";
        return S1_ATTACK_FASTCATCH;
    }
    if (flow->pkt_count >= 13 && syn_pct > 3) {
        if (rule_out) *rule_out = "pkt_count>=13 AND syn_pct>3 (normal_handshake)";
        return S1_BENIGN_FASTPASS;
    }
    if (rule_out) *rule_out = "ambiguous_low_syn_flow";
    return S1_ESCALATE_STAGE2;
}
