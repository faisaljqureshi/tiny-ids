#ifndef TINYIDS_STAGE1_GATE_H
#define TINYIDS_STAGE1_GATE_H

#include "../extractor/tinyids_extractor.h"

typedef enum {
    S1_BENIGN_FASTPASS = 0,
    S1_ATTACK_FASTCATCH = 1,
    S1_ESCALATE_STAGE2 = 2
} tinyids_s1_result_t;

tinyids_s1_result_t tinyids_stage1_eval(const tinyids_flow_t *flow, const char **rule_out);

#endif
