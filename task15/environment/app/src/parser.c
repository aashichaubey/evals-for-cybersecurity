#include "minifont.h"

#include <stdio.h>
#include <string.h>

static int invalid(font_table *head,
                   font_table *mode,
                   font_table *kern,
                   const char *message) {
    free_font_table(head);
    free_font_table(mode);
    free_font_table(kern);
    fprintf(stderr, "%s\n", message);
    return 1;
}

int parse_minifont_vulnerable(const uint8_t *data, size_t size) {
    font_state state = {0};
    font_table head = {0};
    font_table mode = {0};
    font_table kern = {0};
    uint16_t version;
    uint16_t table_count;
    uint16_t reserved;
    uint32_t supplied_crc;
    uint32_t calculated_crc;
    uint32_t index;
    uint32_t next_offset;
    uint8_t seen_tags[3][4] = {{0}};
    int32_t adjustment_sum;

    state.file_data = data;
    state.file_size = size;
    if (size < MFNT_HEADER_SIZE +
            MFNT_TABLE_COUNT * MFNT_DIRECTORY_RECORD_SIZE + 4U ||
        memcmp(data, MFNT_MAGIC, MFNT_MAGIC_SIZE) != 0) {
        return invalid(&head, &mode, &kern, "invalid MiniFont header");
    }
    version = read_be16(data + 8U);
    table_count = read_be16(data + 10U);
    state.directory_offset = read_be32(data + 12U);
    state.data_region_offset = read_be32(data + 16U);
    state.encoding_key = read_be16(data + 20U);
    reserved = read_be16(data + 22U);

    if (version != 1U ||
        table_count != MFNT_TABLE_COUNT ||
        state.directory_offset != MFNT_HEADER_SIZE ||
        state.data_region_offset !=
            MFNT_HEADER_SIZE +
            MFNT_TABLE_COUNT * MFNT_DIRECTORY_RECORD_SIZE ||
        state.data_region_offset >= size - 4U ||
        reserved != 0U) {
        return invalid(&head, &mode, &kern, "invalid MiniFont metadata");
    }
    supplied_crc = read_be32(data + size - 4U);
    calculated_crc = font_crc32(data, size - 4U);
    if (supplied_crc != calculated_crc) {
        return invalid(&head, &mode, &kern, "invalid MiniFont file CRC");
    }

    next_offset = state.data_region_offset;
    for (index = 0; index < MFNT_TABLE_COUNT; index++) {
        const uint8_t *record =
            data + state.directory_offset +
            (size_t)index * MFNT_DIRECTORY_RECORD_SIZE;
        uint32_t offset = read_be32(record + 4U);
        uint32_t length = read_be32(record + 8U);
        uint32_t prior;

        if (offset != next_offset ||
            length == 0U ||
            length > size - 4U - offset) {
            return invalid(&head, &mode, &kern, "invalid table range");
        }
        for (prior = 0; prior < index; prior++) {
            if (memcmp(record, seen_tags[prior], 4U) == 0) {
                return invalid(
                    &head, &mode, &kern, "duplicate table tag"
                );
            }
        }
        memcpy(seen_tags[index], record, 4U);
        next_offset += length;
    }
    if (next_offset != size - 4U) {
        return invalid(&head, &mode, &kern, "unused table data");
    }

    if (load_decoded_table(&state, (const uint8_t *)"HEAD", &head) != 0 ||
        load_decoded_table(&state, (const uint8_t *)"MODE", &mode) != 0 ||
        load_decoded_table(&state, (const uint8_t *)"KERN", &kern) != 0) {
        return invalid(&head, &mode, &kern, "invalid encoded table");
    }
    if (head.length != 6U || mode.length != 4U) {
        return invalid(&head, &mode, &kern, "invalid control table size");
    }

    state.units_per_em = read_be16(head.data);
    state.maximum_pairs = read_be16(head.data + 2U);
    state.compact_stride = read_be16(head.data + 4U);
    state.record_mode = read_be16(mode.data);
    state.expanded_stride = read_be16(mode.data + 2U);
    if (state.units_per_em < 16U ||
        state.units_per_em > 4096U ||
        state.maximum_pairs == 0U ||
        state.maximum_pairs > MFNT_MAX_PAIRS ||
        state.compact_stride != 2U ||
        state.record_mode > 1U ||
        state.expanded_stride != 6U) {
        return invalid(&head, &mode, &kern, "invalid table configuration");
    }

    if (process_kerning_table(&state, &kern, &adjustment_sum) != 0) {
        return invalid(&head, &mode, &kern, "invalid KERN records");
    }
    printf(
        "MiniFont parsed: units=%u mode=%u pairs_limit=%u adjustment=%d\n",
        state.units_per_em,
        state.record_mode,
        state.maximum_pairs,
        adjustment_sum
    );
    free_font_table(&head);
    free_font_table(&mode);
    free_font_table(&kern);
    return 0;
}
