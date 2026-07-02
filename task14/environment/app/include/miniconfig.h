#ifndef MINICONFIG_H
#define MINICONFIG_H

#include <stddef.h>
#include <stdint.h>

#define MCFG_MAGIC "MCFGVM1\0"
#define MCFG_MAGIC_SIZE 8U
#define MCFG_HEADER_SIZE 36U
#define MCFG_INSTRUCTION_SIZE 8U
#define MCFG_MAX_CONSTANTS 8U
#define MCFG_MAX_INSTRUCTIONS 32U
#define MCFG_MAX_SLOTS 8U

typedef struct {
    uint8_t type;
    uint8_t length;
    const uint8_t *data;
} config_constant;

typedef struct {
    uint8_t *data;
    size_t size;
    int owned;
} heap_slot;

typedef struct {
    heap_slot *slots;
    uint16_t slot_count;
} heap_state;

uint16_t read_be16(const uint8_t *data);
uint32_t read_be32(const uint8_t *data);
uint32_t config_crc32(const uint8_t *data, size_t length);
int load_file(const char *path, uint8_t **data, size_t *size);
uint8_t decode_operand(uint8_t encoded,
                       uint16_t operand_key,
                       uint16_t sequence);

int heap_allocate(heap_state *heap, uint8_t slot, size_t size);
int heap_alias(heap_state *heap, uint8_t destination, uint8_t source);
int heap_release(heap_state *heap, uint8_t slot);
int heap_store(heap_state *heap,
               uint8_t slot,
               size_t offset,
               uint8_t value);
void heap_cleanup(heap_state *heap);

int execute_miniconfig_vulnerable(const uint8_t *data, size_t size);

#endif
