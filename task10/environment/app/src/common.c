#include "minimng.h"

#include <stdio.h>
#include <stdlib.h>

uint32_t read_be32(const uint8_t *data) {
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}

uint32_t minimng_checksum(const uint8_t type[4],
                          const uint8_t *payload,
                          uint32_t length) {
    uint32_t sum = 0;
    uint32_t index;

    for (index = 0; index < 4; index++) {
        sum += type[index];
    }
    for (index = 0; index < length; index++) {
        sum += payload[index];
    }
    return sum;
}

int load_file(const char *path, uint8_t **data, size_t *size) {
    FILE *file;
    long file_size;
    uint8_t *buffer;

    *data = NULL;
    *size = 0;
    file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "could not open input file\n");
        return 1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        fprintf(stderr, "could not seek input file\n");
        return 1;
    }
    file_size = ftell(file);
    if (file_size < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        fprintf(stderr, "could not measure input file\n");
        return 1;
    }

    buffer = malloc(file_size == 0 ? 1U : (size_t)file_size);
    if (buffer == NULL) {
        fclose(file);
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (file_size > 0 &&
        fread(buffer, 1, (size_t)file_size, file) != (size_t)file_size) {
        free(buffer);
        fclose(file);
        fprintf(stderr, "could not read input file\n");
        return 1;
    }

    fclose(file);
    *data = buffer;
    *size = (size_t)file_size;
    return 0;
}
