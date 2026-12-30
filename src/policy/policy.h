#ifndef TINYIDS_POLICY_H
#define TINYIDS_POLICY_H

#include "../extractor/tinyids_extractor.h"

typedef enum {
    POLICY_PASS = 0,
    POLICY_TIER1_ALERT = 1,
    POLICY_TIER2_BLOCK = 2,
    POLICY_TIER3_SWARM_BLOCK = 3
} tinyids_policy_action_t;

void tinyids_policy_init(void);
tinyids_policy_action_t tinyids_policy_apply(const tinyids_flow_t *flow, const char *verdict, const char *reason);

#endif
