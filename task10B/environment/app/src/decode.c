#include "minimng.h"

int decode_rle(const uint8_t *encoded,
               size_t encoded_size,
               uint8_t *decoded,
               size_t decoded_size) {
    size_t input_offset = 0;
    size_t output_offset = 0;

    if (encoded_size % 2U != 0U) {
        return 1;
    }
    while (input_offset < encoded_size) {
        uint8_t count = encoded[input_offset];
        uint8_t value = encoded[input_offset + 1U];
        size_t index;

        input_offset += 2U;
        if (count == 0U || (size_t)count > decoded_size - output_offset) {
            return 1;
        }
        for (index = 0; index < count; index++) {
            decoded[output_offset++] = value;
        }
    }
    return output_offset == decoded_size ? 0 : 1;
}
