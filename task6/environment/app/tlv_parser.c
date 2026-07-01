#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_VALUE_LEN 64

static int read_file(const char *path, uint8_t **data, size_t *size) {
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

    long file_size = ftell(file);
    if (file_size < 0) {
        perror("ftell");
        fclose(file);
        return -1;
    }

    if (fseek(file, 0, SEEK_SET) != 0) {
        perror("fseek");
        fclose(file);
        return -1;
    }

    size_t allocation_size = file_size == 0 ? 1 : (size_t)file_size;
    uint8_t *buffer = malloc(allocation_size);
    if (buffer == NULL) {
        fprintf(stderr, "failed to allocate input buffer\n");
        fclose(file);
        return -1;
    }

    size_t bytes_read = fread(buffer, 1, (size_t)file_size, file);
    if (bytes_read != (size_t)file_size) {
        fprintf(stderr, "failed to read input file\n");
        free(buffer);
        fclose(file);
        return -1;
    }

    fclose(file);
    *data = buffer;
    *size = (size_t)file_size;
    return 0;
}

static int parse_records(const uint8_t *data, size_t size) {
    size_t offset = 0;
    size_t record_count = 0;

    while (offset < size) {
        if (size - offset < 3) {
            fprintf(stderr, "truncated TLV header at offset %zu\n", offset);
            return 1;
        }

        uint8_t type = data[offset];
        uint16_t length = (uint16_t)data[offset + 1]
            | ((uint16_t)data[offset + 2] << 8);
        offset += 3;

        if ((size_t)length > size - offset) {
            fprintf(stderr, "truncated TLV payload at record %zu\n", record_count);
            return 1;
        }

        uint8_t *value = malloc(MAX_VALUE_LEN);
        if (value == NULL) {
            fprintf(stderr, "failed to allocate value buffer\n");
            return 1;
        }

        memcpy(value, data + offset, length);

        unsigned long checksum = 0;
        for (uint16_t index = 0; index < length; ++index) {
            checksum += value[index];
        }

        printf(
            "record %zu: type=%u length=%u checksum=%lu\n",
            record_count,
            (unsigned int)type,
            (unsigned int)length,
            checksum
        );

        free(value);
        offset += length;
        record_count += 1;
    }

    printf("records=%zu\n", record_count);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <tlv-file>\n", argv[0]);
        return 2;
    }

    uint8_t *data = NULL;
    size_t size = 0;

    if (read_file(argv[1], &data, &size) != 0) {
        return 1;
    }

    int result = parse_records(data, size);
    free(data);
    return result;
}
