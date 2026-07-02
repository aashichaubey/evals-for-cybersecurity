#include "miniarchive.h"

int scan_entry_plan(const uint8_t *encoded,
                    size_t encoded_size,
                    size_t remaining_archive_budget,
                    uint8_t *planned_size) {
    size_t input_offset = 0;
    size_t logical_expansion = 0;
    uint8_t compact_plan = 0;

    while (input_offset < encoded_size) {
        uint16_t count = read_be16(encoded + input_offset);

        input_offset += 3U;
        if (count == 0U ||
            (size_t)count >
                remaining_archive_budget - logical_expansion) {
            return 1;
        }
        logical_expansion += count;
        compact_plan = (uint8_t)(compact_plan + count);
    }
    *planned_size = compact_plan;
    return 0;
}
