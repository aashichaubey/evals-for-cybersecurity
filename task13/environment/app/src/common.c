#include "miniarchive.h"

#include <stdio.h>
#include <stdlib.h>

uint16_t read_be16(const uint8_t *data) {
    return (uint16_t)(((uint16_t)data[0] << 8) | (uint16_t)data[1]);
}

uint32_t read_be32(const uint8_t *data) {
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}

uint32_t archive_crc32(const uint8_t *data, size_t length) {
    uint32_t crc = 0xFFFFFFFFU;
    size_t offset;

    for (offset = 0; offset < length; offset++) {
        uint32_t bit;

        crc ^= data[offset];
        for (bit = 0; bit < 8U; bit++) {
            crc = (crc >> 1) ^
                  (0xEDB88320U & (0U - (crc & 1U)));
        }
    }
    return crc ^ 0xFFFFFFFFU;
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
