#include "stage2_cnn.h"
#include "stage2_weights.h"

tinyids_s2_verdict_t tinyids_stage2_eval(const tinyids_flow_t *flow, int32_t *logit_out, int32_t *ood_l1_out) {
    int32_t emb[S2_EMB_DIM];
    int32_t steps = TINYIDS_SEQ_K - 2;

    for (int f = 0; f < S2_FILTERS; f++) {
        int32_t sum = 0;
        for (int t = 0; t < steps; t++) {
            int32_t acc = 0;
            for (int k = 0; k < 3; k++) {
                acc += (int32_t)S2_CONV_W[f][0][k] * (int32_t)flow->sizes_q[t + k];
                acc += (int32_t)S2_CONV_W[f][1][k] * (int32_t)flow->iats_q[t + k];
            }
            if (acc < 0) acc = 0;
            sum += (acc >> 7);
        }
        emb[f] = sum / steps;
    }

    int32_t abs_sz_sum = 0;
    int32_t iat_sum = 0;
    for (int t = 0; t < TINYIDS_SEQ_K; t++) {
        int32_t sz = flow->sizes_q[t];
        abs_sz_sum += (sz < 0) ? -sz : sz;
        iat_sum += flow->iats_q[t];
    }
    int32_t iat_mean = iat_sum / TINYIDS_SEQ_K;
    int32_t iat_mad = 0;
    for (int t = 0; t < TINYIDS_SEQ_K; t++) {
        int32_t d = flow->iats_q[t] - iat_mean;
        iat_mad += (d < 0) ? -d : d;
    }

    emb[S2_FILTERS + 0] = (int32_t)flow->tls_seen * 32;
    emb[S2_FILTERS + 1] = (int32_t)flow->tls_ciphers * 4;
    emb[S2_FILTERS + 2] = abs_sz_sum / TINYIDS_SEQ_K;
    emb[S2_FILTERS + 3] = iat_mad / TINYIDS_SEQ_K;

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
