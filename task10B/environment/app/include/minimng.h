#ifndef MINIMNG_H
#define MINIMNG_H

#include <stddef.h>
#include <stdint.h>

#define MINIMNG_MAGIC "MINMNG2\0"
#define MINIMNG_MAGIC_SIZE 8U
#define MINIMNG_MAX_DIMENSION 64U
#define MINIMNG_MAX_PALETTE 32U
#define MINIMNG_MAX_FRAME 256U

typedef struct {
    uint16_t width;
    uint16_t height;
    uint16_t declared_palette_slots;
    uint16_t loaded_palette_entries;
    uint8_t *palette;
    uint8_t *pixels;
} minimng_state;

uint16_t read_be16(const uint8_t *data);
uint32_t read_be32(const uint8_t *data);
uint32_t minimng_crc32(const uint8_t type[4],
                       uint16_t sequence,
                       const uint8_t *payload,
                       uint32_t length);
int load_file(const char *path, uint8_t **data, size_t *size);
int decode_rle(const uint8_t *encoded,
               size_t encoded_size,
               uint8_t *decoded,
               size_t decoded_size);
int render_palette_pixel_vulnerable(minimng_state *state,
                                    uint16_t x,
                                    uint16_t y,
                                    uint16_t palette_index);

int parse_minimng_vulnerable(const uint8_t *data, size_t size);

#endif
