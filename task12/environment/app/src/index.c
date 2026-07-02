#include "miniplist.h"

int lookup_object_offset(plist_state *state,
                         uint32_t object_index,
                         uint32_t *object_offset) {
    if (object_index >= state->declared_object_count) {
        return 1;
    }
    *object_offset = state->offsets[object_index];
    return 0;
}
