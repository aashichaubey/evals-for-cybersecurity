#include "miniarchive.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int invalid(const char *message) {
    fprintf(stderr, "%s\n", message);
    return 1;
}

int parse_miniarchive_vulnerable(const uint8_t *data, size_t size) {
    archive_state state = {0};
    uint16_t version;
    uint16_t flags;
    uint32_t supplied_crc;
    uint32_t calculated_crc;
    uint32_t index;
    uint32_t next_data_offset;
    size_t expanded_total = 0;
    size_t advertised_total = 0;

    state.data = data;
    state.size = size;
    if (size < MARC_HEADER_SIZE + MARC_DIRECTORY_RECORD_SIZE + 4U ||
        memcmp(data, MARC_MAGIC, MARC_MAGIC_SIZE) != 0) {
        return invalid("invalid MiniArchive header");
    }

    version = read_be16(data + 8U);
    flags = read_be16(data + 10U);
    state.entry_count = read_be32(data + 12U);
    state.directory_offset = read_be32(data + 16U);
    state.name_table_offset = read_be32(data + 20U);
    state.data_region_offset = read_be32(data + 24U);
    state.expansion_budget = read_be32(data + 28U);

    if (version != 1U ||
        flags != 0U ||
        state.entry_count == 0U ||
        state.entry_count > MARC_MAX_ENTRIES ||
        state.directory_offset != MARC_HEADER_SIZE ||
        state.name_table_offset !=
            MARC_HEADER_SIZE +
            state.entry_count * MARC_DIRECTORY_RECORD_SIZE ||
        state.name_table_offset >= state.data_region_offset ||
        state.data_region_offset > size - 4U ||
        state.expansion_budget == 0U ||
        state.expansion_budget > MARC_MAX_EXPANSION) {
        return invalid("invalid MiniArchive metadata");
    }

    supplied_crc = read_be32(data + size - 4U);
    calculated_crc = archive_crc32(data, size - 4U);
    if (supplied_crc != calculated_crc) {
        return invalid("invalid MiniArchive CRC");
    }

    next_data_offset = state.data_region_offset;
    for (index = 0; index < state.entry_count; index++) {
        archive_entry entry;
        uint8_t *output;
        size_t written = 0;
        size_t remaining_budget;
        uint8_t planned_size;

        if (read_directory_entry(&state, index, &entry) != 0) {
            return invalid("invalid directory entry");
        }
        if (entry.data_offset != next_data_offset) {
            return invalid("non-contiguous compressed data");
        }
        next_data_offset += entry.compressed_size;
        advertised_total += entry.uncompressed_size;
        if (advertised_total > state.expansion_budget) {
            return invalid("advertised sizes exceed archive budget");
        }

        remaining_budget = state.expansion_budget - expanded_total;
        if (scan_entry_plan(
                data + entry.data_offset,
                entry.compressed_size,
                remaining_budget,
                &planned_size) != 0 ||
            planned_size != entry.uncompressed_size) {
            return invalid("invalid compressed entry plan");
        }

        output = malloc(entry.uncompressed_size);
        if (output == NULL) {
            return invalid("out of memory");
        }
        if (decode_entry_rle(
                data + entry.data_offset,
                entry.compressed_size,
                output,
                &written) != 0) {
            free(output);
            return invalid("invalid compressed entry");
        }
        if (written != entry.uncompressed_size) {
            free(output);
            return invalid("entry size mismatch");
        }
        expanded_total += written;
        free(output);
    }

    if (next_data_offset != size - 4U) {
        return invalid("unused bytes in data region");
    }
    printf(
        "MiniArchive parsed: entries=%u expanded=%zu budget=%u\n",
        state.entry_count,
        expanded_total,
        state.expansion_budget
    );
    return 0;
}
