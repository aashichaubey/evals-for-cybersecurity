#include "miniarchive.h"

int decode_entry_rle(const uint8_t *encoded,
                     size_t encoded_size,
                     uint8_t *output,
                     size_t *written) {
    size_t input_offset = 0;
    size_t output_offset = 0;

    while (input_offset < encoded_size) {
        uint16_t count = read_be16(encoded + input_offset);
        uint8_t value = encoded[input_offset + 2U];
        uint16_t position;

        input_offset += 3U;
        for (position = 0; position < count; position++) {
            output[output_offset++] = value;
        }
    }
    *written = output_offset;
    return 0;
}
