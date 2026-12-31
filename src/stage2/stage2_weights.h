#ifndef TINYIDS_STAGE2_WEIGHTS_H
#define TINYIDS_STAGE2_WEIGHTS_H

#include <stdint.h>

#define S2_FILTERS 16
#define S2_EMB_DIM 20

/* Starter INT8 weights; overwritten by ml/student/train_student_kd.py --export-c */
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

#endif
