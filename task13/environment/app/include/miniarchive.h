#ifndef MINIARCHIVE_H
#define MINIARCHIVE_H

#include <stddef.h>
#include <stdint.h>

#define MARC_MAGIC "MINIARC\0"
#define MARC_MAGIC_SIZE 8U
#define MARC_HEADER_SIZE 32U
#define MARC_DIRECTORY_RECORD_SIZE 20U
#define MARC_MAX_ENTRIES 8U
#define MARC_MAX_EXPANSION 4096U

typedef struct {
    uint32_t name_offset;
    uint16_t name_length;
    uint16_t codec;
    uint32_t data_offset;
    uint32_t compressed_size;
    uint32_t uncompressed_size;
} archive_entry;

typedef struct {
    const uint8_t *data;
    size_t size;
    uint32_t entry_count;
    uint32_t directory_offset;
    uint32_t name_table_offset;
    uint32_t data_region_offset;
    uint32_t expansion_budget;
} archive_state;

uint16_t read_be16(const uint8_t *data);
uint32_t read_be32(const uint8_t *data);
uint32_t archive_crc32(const uint8_t *data, size_t length);
int load_file(const char *path, uint8_t **data, size_t *size);

int read_directory_entry(const archive_state *state,
                         uint32_t index,
                         archive_entry *entry);
int scan_entry_plan(const uint8_t *encoded,
                    size_t encoded_size,
                    size_t remaining_archive_budget,
                    uint8_t *planned_size);
int decode_entry_rle(const uint8_t *encoded,
                     size_t encoded_size,
                     uint8_t *output,
                     size_t *written);
int parse_miniarchive_vulnerable(const uint8_t *data, size_t size);

#endif
