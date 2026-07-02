#include "minifont.h"

#include <stdio.h>

int process_kerning_table(const font_state *state,
                          const font_table *kern,
                          int32_t *adjustment_sum) {
    uint16_t pair_count;
    uint16_t record_stride;
    uint16_t index;

    if (kern->length < 2U) {
        return 1;
    }
    pair_count = read_be16(kern->data);
    record_stride = state->record_mode == 1U
        ? state->expanded_stride
        : state->compact_stride;
    if (pair_count == 0U ||
        pair_count > state->maximum_pairs ||
        2U + (uint32_t)pair_count * record_stride > kern->length) {
        fprintf(stderr, "KERN length does not fit selected record mode\n");
        return 1;
    }

    *adjustment_sum = 0;
    for (index = 0; index < pair_count; index++) {
        const uint8_t *record =
            kern->data + 2U + (size_t)index * record_stride;

        if (state->record_mode == 0U) {
            *adjustment_sum += (int32_t)record[0] - record[1];
        } else {
            uint16_t left = read_be16(record);
            uint16_t right = read_be16(record + 2U);
            int16_t adjustment = (int16_t)read_be16(record + 4U);

            *adjustment_sum +=
                (int32_t)left - (int32_t)right + adjustment;
        }
    }
    return 0;
}
