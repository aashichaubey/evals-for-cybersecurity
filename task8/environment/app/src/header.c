#include "frame.h"

#include <stdio.h>
#include <string.h>

int parse_frame_header(
    const uint8_t *data,
    size_t size,
    FrameHeader *header,
    size_t *payload_offset
) {
    if (size < 9) {
        fprintf(stderr, "truncated frame header\n");
        return -1;
    }

    if (memcmp(data, FRAME_MAGIC, 4) != 0) {
        fprintf(stderr, "invalid frame magic\n");
        return -1;
    }

    uint32_t payload_len = (uint32_t)data[4]
        | ((uint32_t)data[5] << 8)
        | ((uint32_t)data[6] << 16)
        | ((uint32_t)data[7] << 24);

    if (payload_len > MAX_FRAME_PAYLOAD) {
        fprintf(stderr, "payload exceeds maximum frame size\n");
        return -1;
    }

    uint8_t label_len = data[8];
    if (label_len >= sizeof(header->label)) {
        fprintf(stderr, "frame label is too long\n");
        return -1;
    }

    if (size - 9 < label_len) {
        fprintf(stderr, "truncated frame label\n");
        return -1;
    }

    memset(header, 0, sizeof(*header));
    header->payload_len = payload_len;
    header->storage_len = (uint16_t)payload_len;
    header->label_len = label_len;

    /* Label storage includes a dedicated terminator byte. */
    memcpy(header->label, data + 9, label_len);
    header->label[label_len] = '\0';

    *payload_offset = 9 + label_len;
    return 0;
}
