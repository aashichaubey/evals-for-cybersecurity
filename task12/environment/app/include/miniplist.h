#ifndef MINIPLIST_H
#define MINIPLIST_H

#include <stddef.h>
#include <stdint.h>

#define MPLIST_MAGIC "MPLIST1\0"
#define MPLIST_MAGIC_SIZE 8U
#define MPLIST_HEADER_SIZE 28U
#define MPLIST_MAX_OBJECTS 64U
#define MPLIST_MAX_DEPTH 16U

typedef struct {
    const uint8_t *data;
    size_t size;
    uint32_t declared_object_count;
    uint32_t loaded_offset_count;
    uint32_t root_index;
    uint32_t object_table_offset;
    uint32_t offset_table_offset;
    uint32_t *offsets;
    uint32_t visited_objects;
} plist_state;

uint16_t read_be16(const uint8_t *data);
uint32_t read_be32(const uint8_t *data);
uint32_t plist_crc32(const uint8_t *data, size_t length);
int load_file(const char *path, uint8_t **data, size_t *size);

int lookup_object_offset(plist_state *state,
                         uint32_t object_index,
                         uint32_t *object_offset);
int parse_miniplist_vulnerable(const uint8_t *data, size_t size);

#endif
