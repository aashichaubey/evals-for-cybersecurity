#ifndef LIBFRAME_FRAME_H
#define LIBFRAME_FRAME_H

#include <stddef.h>
#include <stdint.h>

#define FRAME_MAGIC "FRM1"
#define MAX_FRAME_PAYLOAD 131071U

typedef struct {
    uint32_t payload_len;
    uint16_t storage_len;
    uint8_t label_len;
    char label[32];
} FrameHeader;

typedef struct {
    FrameHeader header;
    uint8_t *payload;
    size_t capacity;
} Frame;

int parse_frame_header(
    const uint8_t *data,
    size_t size,
    FrameHeader *header,
    size_t *payload_offset
);
int allocate_frame_payload(Frame *frame);
int copy_payload(Frame *frame, const uint8_t *payload_src);
unsigned long frame_checksum(const Frame *frame);
int parse_frame_buffer(const uint8_t *data, size_t size);
int parse_frame_file(const char *path);
int stream_frame_file(const char *path);

#endif
