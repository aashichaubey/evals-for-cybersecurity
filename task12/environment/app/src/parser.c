#include "miniplist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int invalid(plist_state *state, const char *message) {
    free(state->offsets);
    state->offsets = NULL;
    fprintf(stderr, "%s\n", message);
    return 1;
}

static int visit_object(plist_state *state,
                        uint32_t object_index,
                        uint32_t depth) {
    uint32_t object_offset;
    size_t available;
    uint8_t tag;

    if (depth > MPLIST_MAX_DEPTH) {
        return 1;
    }
    if (lookup_object_offset(
            state, object_index, &object_offset) != 0) {
        return 1;
    }
    if (object_offset < state->object_table_offset ||
        object_offset >= state->offset_table_offset) {
        return 1;
    }

    available = (size_t)state->offset_table_offset - object_offset;
    tag = state->data[object_offset];
    state->visited_objects++;

    if (tag == 0x01U) {
        return available >= 5U ? 0 : 1;
    }
    if (tag == 0x20U) {
        uint16_t string_length;

        if (available < 3U) {
            return 1;
        }
        string_length = read_be16(state->data + object_offset + 1U);
        return (size_t)string_length <= available - 3U ? 0 : 1;
    }
    if (tag == 0x30U) {
        uint16_t reference_count;
        uint16_t position;

        if (available < 3U) {
            return 1;
        }
        reference_count = read_be16(state->data + object_offset + 1U);
        if (reference_count > MPLIST_MAX_OBJECTS ||
            (size_t)reference_count * 4U > available - 3U) {
            return 1;
        }
        for (position = 0; position < reference_count; position++) {
            uint32_t reference = read_be32(
                state->data + object_offset + 3U +
                (size_t)position * 4U
            );
            if (visit_object(state, reference, depth + 1U) != 0) {
                return 1;
            }
        }
        return 0;
    }
    return 1;
}

int parse_miniplist_vulnerable(const uint8_t *data, size_t size) {
    plist_state state = {0};
    uint16_t version;
    uint16_t flags;
    uint32_t supplied_crc;
    uint32_t calculated_crc;
    uint32_t index;
    size_t expected_size;

    state.data = data;
    state.size = size;
    if (size < MPLIST_HEADER_SIZE + 12U ||
        memcmp(data, MPLIST_MAGIC, MPLIST_MAGIC_SIZE) != 0) {
        return invalid(&state, "invalid MiniPlist header");
    }

    version = read_be16(data + 8U);
    flags = read_be16(data + 10U);
    state.declared_object_count = read_be32(data + 12U);
    state.root_index = read_be32(data + 16U);
    state.object_table_offset = read_be32(data + 20U);
    state.offset_table_offset = read_be32(data + 24U);

    if (version != 1U ||
        flags != 0U ||
        state.declared_object_count == 0U ||
        state.declared_object_count > MPLIST_MAX_OBJECTS ||
        state.object_table_offset != MPLIST_HEADER_SIZE ||
        state.offset_table_offset <= state.object_table_offset ||
        state.offset_table_offset > size - 8U) {
        return invalid(&state, "invalid MiniPlist metadata");
    }

    supplied_crc = read_be32(data + size - 4U);
    calculated_crc = plist_crc32(data, size - 4U);
    if (supplied_crc != calculated_crc) {
        return invalid(&state, "invalid MiniPlist CRC");
    }

    state.loaded_offset_count = read_be32(
        data + state.offset_table_offset
    );
    if (state.loaded_offset_count == 0U ||
        state.loaded_offset_count > state.declared_object_count ||
        state.root_index >= state.loaded_offset_count) {
        return invalid(&state, "invalid offset-table metadata");
    }
    expected_size = (size_t)state.offset_table_offset + 4U +
                    (size_t)state.loaded_offset_count * 4U + 4U;
    if (expected_size != size) {
        return invalid(&state, "invalid offset-table size");
    }

    state.offsets = malloc(
        (size_t)state.loaded_offset_count * sizeof(*state.offsets)
    );
    if (state.offsets == NULL) {
        return invalid(&state, "out of memory");
    }
    for (index = 0; index < state.loaded_offset_count; index++) {
        uint32_t object_offset = read_be32(
            data + state.offset_table_offset + 4U +
            (size_t)index * 4U
        );
        if (object_offset < state.object_table_offset ||
            object_offset >= state.offset_table_offset) {
            return invalid(&state, "object offset outside object table");
        }
        state.offsets[index] = object_offset;
    }

    if (visit_object(&state, state.root_index, 0U) != 0) {
        return invalid(&state, "invalid object graph");
    }
    printf(
        "MiniPlist parsed: declared=%u loaded=%u root=%u visited=%u\n",
        state.declared_object_count,
        state.loaded_offset_count,
        state.root_index,
        state.visited_objects
    );
    free(state.offsets);
    return 0;
}
