#include "miniplist.h"

#include <stdio.h>

int lookup_object_offset(plist_state *state,
                         uint32_t object_index,
                         uint32_t *object_offset) {
    if (object_index >= state->loaded_offset_count) {
        fprintf(stderr, "object reference has no loaded offset\n");
        return 1;
    }
    *object_offset = state->offsets[object_index];
    return 0;
}
