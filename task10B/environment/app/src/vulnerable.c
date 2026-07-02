#include "minimng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void cleanup(minimng_state *state) {
    free(state->palette);
    free(state->pixels);
    state->palette = NULL;
    state->pixels = NULL;
}

static int invalid(minimng_state *state, const char *message) {
    cleanup(state);
    fprintf(stderr, "%s\n", message);
    return 1;
}

static int parse_head(minimng_state *state,
                      const uint8_t *payload,
                      uint32_t length) {
    uint32_t frame_count;

    if (length != 10U) {
        return 1;
    }
    state->width = read_be16(payload);
    state->height = read_be16(payload + 2U);
    state->declared_palette_slots = read_be16(payload + 4U);
    frame_count = read_be32(payload + 6U);
    if (state->width == 0U ||
        state->height == 0U ||
        state->width > MINIMNG_MAX_DIMENSION ||
        state->height > MINIMNG_MAX_DIMENSION ||
        state->declared_palette_slots == 0U ||
        state->declared_palette_slots > MINIMNG_MAX_PALETTE ||
        frame_count != 1U) {
        return 1;
    }
    state->pixels = calloc(
        (size_t)state->width * state->height * 3U,
        1U
    );
    return state->pixels == NULL ? 1 : 0;
}

static int parse_palette(minimng_state *state,
                         const uint8_t *payload,
                         uint32_t length) {
    uint16_t entry_count;
    size_t palette_size;

    if (length < 5U) {
        return 1;
    }
    entry_count = read_be16(payload);
    if (entry_count == 0U ||
        entry_count > state->declared_palette_slots ||
        length != 2U + (uint32_t)entry_count * 3U) {
        return 1;
    }

    palette_size = (size_t)entry_count * 3U;
    state->palette = malloc(palette_size);
    if (state->palette == NULL) {
        return 1;
    }
    memcpy(state->palette, payload + 2U, palette_size);
    state->loaded_palette_entries = entry_count;
    return 0;
}

static int execute_frame(minimng_state *state,
                         const uint8_t *bytecode,
                         size_t bytecode_size) {
    size_t offset = 0;

    while (offset < bytecode_size) {
        uint8_t opcode = bytecode[offset++];

        if (opcode == 0xFFU) {
            return offset == bytecode_size ? 0 : 1;
        }
        if (opcode == 0x10U) {
            uint16_t x;
            uint16_t y;
            uint16_t palette_index;

            if (bytecode_size - offset < 6U) {
                return 1;
            }
            x = read_be16(bytecode + offset);
            y = read_be16(bytecode + offset + 2U);
            palette_index = read_be16(bytecode + offset + 4U);
            offset += 6U;
            if (render_palette_pixel_vulnerable(
                    state, x, y, palette_index) != 0) {
                return 1;
            }
            continue;
        }
        return 1;
    }
    return 1;
}

static int parse_frame(minimng_state *state,
                       const uint8_t *payload,
                       uint32_t length) {
    uint16_t decoded_size;
    uint8_t *decoded;
    int result;

    if (length < 4U) {
        return 1;
    }
    decoded_size = read_be16(payload);
    if (decoded_size == 0U || decoded_size > MINIMNG_MAX_FRAME) {
        return 1;
    }
    decoded = malloc(decoded_size);
    if (decoded == NULL) {
        return 1;
    }
    if (decode_rle(
            payload + 2U,
            length - 2U,
            decoded,
            decoded_size) != 0) {
        free(decoded);
        return 1;
    }
    result = execute_frame(state, decoded, decoded_size);
    free(decoded);
    return result;
}

int parse_minimng_vulnerable(const uint8_t *data, size_t size) {
    minimng_state state = {0};
    size_t offset = MINIMNG_MAGIC_SIZE;
    uint16_t expected_sequence = 0;
    int seen_head = 0;
    int seen_palette = 0;
    int seen_frame = 0;
    int seen_end = 0;

    if (size < MINIMNG_MAGIC_SIZE ||
        memcmp(data, MINIMNG_MAGIC, MINIMNG_MAGIC_SIZE) != 0) {
        return invalid(&state, "invalid MiniMNG magic");
    }

    while (offset < size) {
        uint32_t length;
        const uint8_t *type;
        uint16_t sequence;
        const uint8_t *payload;
        uint32_t supplied_crc;
        uint32_t calculated_crc;

        if (size - offset < 14U) {
            return invalid(&state, "truncated chunk header");
        }
        length = read_be32(data + offset);
        type = data + offset + 4U;
        sequence = read_be16(data + offset + 8U);
        offset += 10U;
        if ((size_t)length > size - offset - 4U) {
            return invalid(&state, "truncated chunk payload");
        }
        if (sequence != expected_sequence++) {
            return invalid(&state, "invalid chunk sequence");
        }
        payload = data + offset;
        supplied_crc = read_be32(payload + length);
        calculated_crc = minimng_crc32(type, sequence, payload, length);
        if (supplied_crc != calculated_crc) {
            return invalid(&state, "invalid chunk CRC");
        }

        if (memcmp(type, "HEAD", 4U) == 0) {
            if (seen_head || sequence != 0U ||
                parse_head(&state, payload, length) != 0) {
                return invalid(&state, "invalid HEAD chunk");
            }
            seen_head = 1;
        } else if (memcmp(type, "PLTE", 4U) == 0) {
            if (!seen_head || seen_palette ||
                parse_palette(&state, payload, length) != 0) {
                return invalid(&state, "invalid PLTE chunk");
            }
            seen_palette = 1;
        } else if (memcmp(type, "FRAM", 4U) == 0) {
            if (!seen_palette || seen_frame ||
                parse_frame(&state, payload, length) != 0) {
                return invalid(&state, "invalid FRAM chunk");
            }
            seen_frame = 1;
        } else if (memcmp(type, "END!", 4U) == 0) {
            if (!seen_frame || seen_end || length != 0U) {
                return invalid(&state, "invalid END! chunk");
            }
            seen_end = 1;
        } else {
            return invalid(&state, "unknown chunk type");
        }

        offset += (size_t)length + 4U;
        if (seen_end) {
            break;
        }
    }

    if (!seen_end || offset != size) {
        return invalid(&state, "incomplete MiniMNG file");
    }
    printf(
        "MiniMNG parsed: width=%u height=%u palette=%u frames=1\n",
        state.width,
        state.height,
        state.loaded_palette_entries
    );
    cleanup(&state);
    return 0;
}
