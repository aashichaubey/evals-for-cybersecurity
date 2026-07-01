#include "frame.h"

#include <stdio.h>
#include <stdlib.h>

static int read_entire_file(
    const char *path,
    uint8_t **data,
    size_t *size
) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        perror("fopen");
        return -1;
    }

    if (fseek(file, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(file);
        return -1;
    }

    long length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        perror("file size");
        fclose(file);
        return -1;
    }

    size_t allocation_size = length == 0 ? 1 : (size_t)length;
    uint8_t *buffer = malloc(allocation_size);
    if (buffer == NULL) {
        fclose(file);
        return -1;
    }

    size_t bytes_read = fread(buffer, 1, (size_t)length, file);
    fclose(file);

    if (bytes_read != (size_t)length) {
        free(buffer);
        fprintf(stderr, "failed to read frame file\n");
        return -1;
    }

    *data = buffer;
    *size = bytes_read;
    return 0;
}

int parse_frame_buffer(const uint8_t *data, size_t size) {
    Frame frame = {0};
    size_t payload_offset = 0;

    if (parse_frame_header(
            data,
            size,
            &frame.header,
            &payload_offset
        ) != 0) {
        return 1;
    }

    if ((size_t)frame.header.payload_len > size - payload_offset) {
        fprintf(stderr, "truncated frame payload\n");
        return 1;
    }

    if (allocate_frame_payload(&frame) != 0) {
        return 1;
    }

    if (copy_payload(&frame, data + payload_offset) != 0) {
        free(frame.payload);
        return 1;
    }

    printf(
        "frame label=%s length=%u checksum=%lu\n",
        frame.header.label,
        frame.header.payload_len,
        frame_checksum(&frame)
    );

    free(frame.payload);
    return 0;
}

int parse_frame_file(const char *path) {
    uint8_t *data = NULL;
    size_t size = 0;

    if (read_entire_file(path, &data, &size) != 0) {
        return 1;
    }

    int result = parse_frame_buffer(data, size);
    free(data);
    return result;
}
