#include "frame.h"

#include <stdio.h>
#include <stdlib.h>

int stream_frame_file(const char *path) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        perror("fopen");
        return 1;
    }

    uint8_t *buffer = NULL;
    size_t size = 0;
    size_t capacity = 0;
    uint8_t chunk[4096];

    while (1) {
        size_t count = fread(chunk, 1, sizeof(chunk), file);
        if (count == 0) {
            if (ferror(file)) {
                fprintf(stderr, "stream read failed\n");
                free(buffer);
                fclose(file);
                return 1;
            }
            break;
        }

        if (size + count > capacity) {
            size_t next_capacity = capacity == 0 ? 4096 : capacity;
            while (next_capacity < size + count) {
                next_capacity *= 2;
            }

            uint8_t *resized = realloc(buffer, next_capacity);
            if (resized == NULL) {
                free(buffer);
                fclose(file);
                return 1;
            }

            buffer = resized;
            capacity = next_capacity;
        }

        for (size_t index = 0; index < count; ++index) {
            buffer[size + index] = chunk[index];
        }
        size += count;
    }

    fclose(file);

    if (buffer == NULL) {
        buffer = malloc(1);
        if (buffer == NULL) {
            return 1;
        }
    }

    int result = parse_frame_buffer(buffer, size);
    free(buffer);
    return result;
}
