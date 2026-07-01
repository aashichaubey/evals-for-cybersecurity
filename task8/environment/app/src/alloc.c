#include "frame.h"

#include <stdio.h>
#include <stdlib.h>

int allocate_frame_payload(Frame *frame) {
    size_t allocation_size = frame->header.storage_len;
    if (allocation_size == 0) {
        allocation_size = 1;
    }

    frame->payload = malloc(allocation_size);
    if (frame->payload == NULL) {
        fprintf(stderr, "payload allocation failed\n");
        return -1;
    }

    frame->capacity = allocation_size;
    return 0;
}
