#include "stage2_cnn.h"

#define S2_FILTERS 16
#define S2_EMB_DIM (S2_FILTERS + 4)

/* Placeholder INT8 kernel weights; overwritten by ml/student/train_student_kd.py */
static const int8_t S2_CONV_W[S2_FILTERS][2][3] = {
    {{12, -8, 15}, {4, 10, -6}},   {{-9, 14, -5}, {11, -3, 7}},
    {{6, 6, -12}, {-8, 12, 4}},    {{18, -10, 2}, {3, -9, 14}},
    {{-14, 7, 11}, {9, 5, -12}},   {{5, -15, 13}, {-6, 11, 8}},
    {{10, 9, -11}, {12, -14, 3}},  {{-7, -8, 16}, {6, 9, -10}},
    {{13, -12, 4}, {-11, 8, 9}},   {{-5, 17, -9}, {7, -12, 6}},
    {{8, -6, -13}, {14, 4, -8}},   {{-12, 10, 7}, {-4, 15, -5}},
    {{15, -7, 8}, {5, -11, 12}},   {{-6, 12, -10}, {10, 7, -9}},
    {{9, 11, -14}, {-13, 6, 8}},   {{-11, -5, 14}, {8, -10, 11}}
};

static const int8_t S2_HEAD_W[S2_EMB_DIM] = {
    4, -3, 5, -2, 6, -4, 3, -5, 2, -6, 4, -3, 5, -2, 3, -4, -18, -12, -6, -24
};
static const int32_t S2_HEAD_B = 120;

static const int32_t S2_BENIGN_CENTROID[S2_EMB_DIM] = {
    18, 15, 14, 19, 16, 14, 20, 13, 17, 15, 16, 14, 18, 15, 17, 16, 32, 48, 65, 28
};
static const int32_t S2_OOD_THRESHOLD_L1 = 155;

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
