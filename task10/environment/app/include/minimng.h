#ifndef MINIMNG_H
#define MINIMNG_H

#include <stddef.h>
#include <stdint.h>

#define MINIMNG_MAGIC "MINIMNG\0"
#define MINIMNG_MAGIC_SIZE 8U
#define MINIMNG_MAX_DATA 1024U

uint32_t read_be32(const uint8_t *data);
uint32_t minimng_checksum(const uint8_t type[4],
                          const uint8_t *payload,
                          uint32_t length);
int load_file(const char *path, uint8_t **data, size_t *size);

int parse_minimng_vulnerable(const uint8_t *data, size_t size);
int parse_minimng_fixed(const uint8_t *data, size_t size);

#endif
