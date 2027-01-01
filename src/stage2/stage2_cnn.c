#include "stage2_cnn.h"
#include "stage2_weights.h"

tinyids_s2_verdict_t tinyids_stage2_eval(const tinyids_flow_t *flow, int32_t *logit_out, int32_t *ood_l1_out) {
    int32_t h[S2_FILTERS];
    int32_t emb[S2_EMB_DIM];
    int32_t steps = TINYIDS_SEQ_K - 2;

    /* Layer 1: Conv1d(2, 16, kernel_size=3) + ReLU + GlobalMeanPool */
    for (int f = 0; f < S2_FILTERS; f++) {
        int32_t sum = 0;
        for (int t = 0; t < steps; t++) {
            int32_t acc = S2_CONV_B[f];
            for (int k = 0; k < 3; k++) {
                acc += (int32_t)S2_CONV_W[f][0][k] * (int32_t)flow->sizes_q[t + k];
                acc += (int32_t)S2_CONV_W[f][1][k] * (int32_t)flow->iats_q[t + k];
            }
            if (acc < 0) acc = 0;
            sum += (acc >> 7);
        }
        h[f] = sum / steps;
    }

    /* Layer 2: Linear(16, 20) + ReLU (matches EarlyStudentCNN.proj in PyTorch) */
    for (int i = 0; i < S2_EMB_DIM; i++) {
        int32_t acc = S2_PROJ_B[i];
        for (int f = 0; f < S2_FILTERS; f++) {
            acc += (int32_t)S2_PROJ_W[i][f] * h[f];
        }
        if (acc < 0) acc = 0;
        emb[i] = (acc >> 7);
    }

    /* Layer 3: Attack-vs-benign linear head + L1 distance to benign centroid */
    int32_t logit = S2_HEAD_B;
    int32_t ood_l1 = 0;
    for (int i = 0; i < S2_EMB_DIM; i++) {
        logit += emb[i] * (int32_t)S2_HEAD_W[i];
        int32_t diff = emb[i] - S2_BENIGN_CENTROID[i];
        ood_l1 += (diff < 0) ? -diff : diff;
    }

    if (logit_out) *logit_out = logit;
    if (ood_l1_out) *ood_l1_out = ood_l1;

    if (logit > 0) return S2_KNOWN_ATTACK;
    if (ood_l1 > S2_OOD_THRESHOLD_L1) return S2_UNSEEN_ANOMALY;
    return S2_BENIGN;
}
