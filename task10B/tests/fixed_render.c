#include "minimng.h"

#include <stdio.h>

int render_palette_pixel_vulnerable(minimng_state *state,
                                    uint16_t x,
                                    uint16_t y,
                                    uint16_t palette_index) {
    size_t palette_offset;
    size_t pixel_offset;

    if (x >= state->width || y >= state->height) {
        return 1;
    }
    if (palette_index >= state->loaded_palette_entries) {
        fprintf(stderr, "palette index exceeds loaded palette\n");
        return 1;
    }

    palette_offset = (size_t)palette_index * 3U;
    pixel_offset = ((size_t)y * state->width + x) * 3U;
    state->pixels[pixel_offset] = state->palette[palette_offset];
    state->pixels[pixel_offset + 1U] = state->palette[palette_offset + 1U];
    state->pixels[pixel_offset + 2U] = state->palette[palette_offset + 2U];
    return 0;
}
