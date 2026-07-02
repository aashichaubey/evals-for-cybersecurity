#include "minimng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int invalid(const char *message) {
    fprintf(stderr, "%s\n", message);
    return 1;
}

int parse_minimng_vulnerable(const uint8_t *data, size_t size) {
    size_t offset = MINIMNG_MAGIC_SIZE;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t loops = 0;
    uint32_t data_sum = 0;
    int seen_head = 0;
    int seen_end = 0;

    if (size < MINIMNG_MAGIC_SIZE ||
        memcmp(data, MINIMNG_MAGIC, MINIMNG_MAGIC_SIZE) != 0) {
        return invalid("invalid MiniMNG magic");
    }

    while (offset < size) {
        uint32_t length;
        const uint8_t *type;
        uint8_t *payload = NULL;
        uint32_t expected_checksum;
        uint32_t actual_checksum;

        if (size - offset < 12U) {
            return invalid("truncated chunk header");
        }
        length = read_be32(data + offset);
        type = data + offset + 4U;
        offset += 8U;
        if ((size_t)length > size - offset - 4U) {
            return invalid("truncated chunk payload");
        }
        if (length > 0U) {
            payload = malloc(length);
            if (payload == NULL) {
                return invalid("out of memory");
            }
            memcpy(payload, data + offset, length);
        }

        expected_checksum = read_be32(data + offset + length);
        actual_checksum = minimng_checksum(type, payload, length);
        if (expected_checksum != actual_checksum) {
            free(payload);
            return invalid("invalid chunk checksum");
        }

        if (memcmp(type, "HEAD", 4) == 0) {
            if (seen_head || length != 8U || offset != 16U) {
                free(payload);
                return invalid("invalid HEAD chunk");
            }
            width = read_be32(payload);
            height = read_be32(payload + 4U);
            seen_head = 1;
        } else if (memcmp(type, "LOOP", 4) == 0) {
            uint8_t loop_level;
            uint32_t loop_count;

            if (!seen_head || length == 0U) {
                free(payload);
                return invalid("invalid LOOP chunk");
            }
            loop_level = payload[0];
            loop_count = read_be32(payload + 1U);
            (void)loop_level;
            loops += loop_count;
        } else if (memcmp(type, "DATA", 4) == 0) {
            uint32_t index;

            if (!seen_head || length > MINIMNG_MAX_DATA) {
                free(payload);
                return invalid("invalid DATA chunk");
            }
            for (index = 0; index < length; index++) {
                data_sum += payload[index];
            }
        } else if (memcmp(type, "END!", 4) == 0) {
            if (!seen_head || length != 0U) {
                free(payload);
                return invalid("invalid END! chunk");
            }
            seen_end = 1;
        } else {
            free(payload);
            return invalid("unknown chunk type");
        }

        free(payload);
        offset += (size_t)length + 4U;
        if (seen_end) {
            break;
        }
    }

    if (!seen_head || !seen_end || offset != size) {
        return invalid("incomplete MiniMNG file");
    }
    printf("MiniMNG parsed: width=%u height=%u loops=%u data_sum=%u\n",
           width, height, loops, data_sum);
    return 0;
}
