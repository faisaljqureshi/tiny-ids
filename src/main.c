#include "extractor/tinyids_extractor.h"
#include "stage1/stage1_gate.h"
#include "stage2/stage2_cnn.h"
#include "policy/policy.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t total_flows;
    uint32_t s1_pass;
    uint32_t s1_catch;
    uint32_t s2_benign;
    uint32_t s2_known;
    uint32_t s2_unseen;
} run_stats_t;

static void on_flow_ready(const tinyids_flow_t *flow, void *user) {
    run_stats_t *st = (run_stats_t *)user;
    st->total_flows++;

    const char *rule = NULL;
    tinyids_s1_result_t s1 = tinyids_stage1_eval(flow, &rule);
    if (s1 == S1_BENIGN_FASTPASS) {
        st->s1_pass++;
        return;
    }
    if (s1 == S1_ATTACK_FASTCATCH) {
        st->s1_catch++;
        tinyids_policy_apply(flow, "STAGE1_SCAN_OR_FLOOD", rule ? rule : "stage1_rule");
        return;
    }

    int32_t logit = 0, ood = 0;
    tinyids_s2_verdict_t s2 = tinyids_stage2_eval(flow, &logit, &ood);
    if (s2 == S2_BENIGN) {
        st->s2_benign++;
    } else if (s2 == S2_KNOWN_ATTACK) {
        st->s2_known++;
        tinyids_policy_apply(flow, "STAGE2_KNOWN_ATTACK", "int8_cnn_positive");
    } else {
        st->s2_unseen++;
        tinyids_policy_apply(flow, "STAGE2_UNSEEN_OOD", "benign_centroid_ood");
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage:\n  %s --pcap <file.pcap>\n  %s --iface <eth0>\n", argv[0], argv[0]);
        return 1;
    }

    tinyids_policy_init();
    run_stats_t st;
    memset(&st, 0, sizeof(st));

    tinyids_extractor_t *ext = tinyids_extractor_create(on_flow_ready, &st);
    if (!ext) {
        fprintf(stderr, "Failed to allocate extractor\n");
        return 1;
    }

    int rc = 0;
    if (strcmp(argv[1], "--pcap") == 0) {
        rc = tinyids_extractor_read_pcap(ext, argv[2]);
    }
#ifdef USE_LIBPCAP
    else if (strcmp(argv[1], "--iface") == 0) {
        rc = tinyids_extractor_run_live(ext, argv[2]);
    }
#endif
    else {
        fprintf(stderr, "Unknown mode: %s\n", argv[1]);
        rc = 1;
    }

    printf("\nTiny-IDS Summary: flows=%u s1_pass=%u s1_catch=%u s2_benign=%u s2_known=%u s2_unseen=%u evictions=%u\n",
           st.total_flows, st.s1_pass, st.s1_catch, st.s2_benign, st.s2_known, st.s2_unseen,
           tinyids_extractor_evictions(ext));

    tinyids_extractor_destroy(ext);
    return rc;
}
