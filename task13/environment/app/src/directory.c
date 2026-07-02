#include "miniarchive.h"

int read_directory_entry(const archive_state *state,
                         uint32_t index,
                         archive_entry *entry) {
    size_t record_offset;
    const uint8_t *record;
    size_t name_region_size;

    if (index >= state->entry_count) {
        return 1;
    }
    record_offset = (size_t)state->directory_offset +
                    (size_t)index * MARC_DIRECTORY_RECORD_SIZE;
    if (record_offset + MARC_DIRECTORY_RECORD_SIZE >
        state->name_table_offset) {
        return 1;
    }

    record = state->data + record_offset;
    entry->name_offset = read_be32(record);
    entry->name_length = read_be16(record + 4U);
    entry->codec = read_be16(record + 6U);
    entry->data_offset = read_be32(record + 8U);
    entry->compressed_size = read_be32(record + 12U);
    entry->uncompressed_size = read_be32(record + 16U);

    name_region_size = (size_t)state->data_region_offset -
                       state->name_table_offset;
    if (entry->name_length == 0U ||
        entry->name_offset > name_region_size ||
        entry->name_length > name_region_size - entry->name_offset) {
        return 1;
    }
    if (entry->codec != 1U ||
        entry->compressed_size == 0U ||
        entry->compressed_size % 3U != 0U ||
        entry->uncompressed_size == 0U ||
        entry->uncompressed_size > UINT8_MAX ||
        entry->data_offset < state->data_region_offset ||
        entry->data_offset > state->size - 4U ||
        entry->compressed_size >
            state->size - 4U - entry->data_offset) {
        return 1;
    }
    return 0;
}
