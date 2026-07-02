#ifndef MINIFONT_H
#define MINIFONT_H

#include <stddef.h>
#include <stdint.h>

#define MFNT_MAGIC "MINIFNT\0"
#define MFNT_MAGIC_SIZE 8U
#define MFNT_HEADER_SIZE 24U
#define MFNT_DIRECTORY_RECORD_SIZE 16U
#define MFNT_TABLE_COUNT 3U
#define MFNT_MAX_PAIRS 64U

typedef struct {
    uint8_t tag[4];
    uint32_t offset;
    uint32_t length;
    uint32_t checksum;
} font_directory_entry;

typedef struct {
    uint8_t *data;
    uint32_t length;
} font_table;

typedef struct {
    const uint8_t *file_data;
    size_t file_size;
    uint32_t directory_offset;
    uint32_t data_region_offset;
    uint16_t encoding_key;
    uint16_t units_per_em;
    uint16_t maximum_pairs;
    uint16_t compact_stride;
    uint16_t record_mode;
    uint16_t expanded_stride;
} font_state;

uint16_t read_be16(const uint8_t *data);
uint32_t read_be32(const uint8_t *data);
uint32_t font_crc32(const uint8_t *data, size_t length);
int load_file(const char *path, uint8_t **data, size_t *size);

int load_decoded_table(const font_state *state,
                       const uint8_t tag[4],
                       font_table *table);
void free_font_table(font_table *table);
int process_kerning_table(const font_state *state,
                          const font_table *kern,
                          int32_t *adjustment_sum);
int parse_minifont_vulnerable(const uint8_t *data, size_t size);

#endif
