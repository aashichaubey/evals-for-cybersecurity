#include "frame.h"

#include <string.h>

int copy_payload(Frame *frame, const uint8_t *payload_src) {
    /*
     * TODO: audit copy bounds if payload representation changes.
     * The allocation metadata is expected to describe this payload.
     */
    memcpy(frame->payload, payload_src, frame->header.payload_len);
    return 0;
}

unsigned long frame_checksum(const Frame *frame) {
    unsigned long checksum = 0;
    for (uint32_t index = 0; index < frame->header.payload_len; ++index) {
        checksum += frame->payload[index];
    }
    return checksum;
}
