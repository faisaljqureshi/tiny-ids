#ifndef TINYIDS_STAGE2_CNN_H
#define TINYIDS_STAGE2_CNN_H

#include "../extractor/tinyids_extractor.h"

typedef enum {
    S2_BENIGN = 0,
    S2_KNOWN_ATTACK = 1,
    S2_UNSEEN_ANOMALY = 2
} tinyids_s2_verdict_t;

tinyids_s2_verdict_t tinyids_stage2_eval(const tinyids_flow_t *flow, int32_t *logit_out, int32_t *ood_l1_out);

#endif
