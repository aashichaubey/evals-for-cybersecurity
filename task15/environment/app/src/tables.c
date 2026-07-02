#include "minifont.h"

#include <stdlib.h>
#include <string.h>

int load_decoded_table(const font_state *state,
                       const uint8_t tag[4],
                       font_table *table) {
    uint32_t index;

    table->data = NULL;
    table->length = 0;
    for (index = 0; index < MFNT_TABLE_COUNT; index++) {
        size_t directory_position =
            (size_t)state->directory_offset +
            (size_t)index * MFNT_DIRECTORY_RECORD_SIZE;
        const uint8_t *record = state->file_data + directory_position;
        uint32_t offset;
        uint32_t length;
        uint32_t expected_checksum;
        uint8_t *checksum_input;
        uint32_t byte_index;

        if (memcmp(record, tag, 4U) != 0) {
            continue;
        }
        offset = read_be32(record + 4U);
        length = read_be32(record + 8U);
        expected_checksum = read_be32(record + 12U);
        if (length == 0U ||
            offset < state->data_region_offset ||
            offset > state->file_size - 4U ||
            length > state->file_size - 4U - offset) {
            return 1;
        }

        table->data = malloc(length);
        checksum_input = malloc((size_t)length + 4U);
        if (table->data == NULL || checksum_input == NULL) {
            free(table->data);
            free(checksum_input);
            table->data = NULL;
            return 1;
        }
        memcpy(checksum_input, tag, 4U);
        for (byte_index = 0; byte_index < length; byte_index++) {
            uint8_t mask = (uint8_t)(
                state->encoding_key + tag[0] + byte_index * 13U
            );
            table->data[byte_index] =
                state->file_data[offset + byte_index] ^ mask;
            checksum_input[4U + byte_index] = table->data[byte_index];
        }
        if (font_crc32(checksum_input, (size_t)length + 4U) !=
            expected_checksum) {
            free(checksum_input);
            free(table->data);
            table->data = NULL;
            return 1;
        }
        free(checksum_input);
        table->length = length;
        return 0;
    }
    return 1;
}

void free_font_table(font_table *table) {
    free(table->data);
    table->data = NULL;
    table->length = 0;
}
