#include "miniconfig.h"

#include <stdio.h>
#include <stdlib.h>

int heap_allocate(heap_state *heap, uint8_t slot, size_t size) {
    if (slot >= heap->slot_count ||
        size == 0U ||
        size > 256U ||
        heap->slots[slot].data != NULL) {
        return 1;
    }
    heap->slots[slot].data = malloc(size);
    if (heap->slots[slot].data == NULL) {
        return 1;
    }
    heap->slots[slot].size = size;
    heap->slots[slot].owned = 1;
    return 0;
}

int heap_alias(heap_state *heap, uint8_t destination, uint8_t source) {
    if (destination >= heap->slot_count ||
        source >= heap->slot_count ||
        destination == source ||
        heap->slots[destination].data != NULL ||
        heap->slots[source].data == NULL) {
        return 1;
    }
    heap->slots[destination].data = heap->slots[source].data;
    heap->slots[destination].size = heap->slots[source].size;
    heap->slots[destination].owned = 0;
    return 0;
}

int heap_release(heap_state *heap, uint8_t slot) {
    uint8_t *released;
    uint16_t index;

    if (slot >= heap->slot_count ||
        heap->slots[slot].data == NULL ||
        !heap->slots[slot].owned) {
        return 1;
    }
    released = heap->slots[slot].data;
    for (index = 0; index < heap->slot_count; index++) {
        if (heap->slots[index].data == released) {
            heap->slots[index].data = NULL;
            heap->slots[index].size = 0;
            heap->slots[index].owned = 0;
        }
    }
    free(released);
    return 0;
}

int heap_store(heap_state *heap,
               uint8_t slot,
               size_t offset,
               uint8_t value) {
    if (slot >= heap->slot_count ||
        heap->slots[slot].data == NULL) {
        fprintf(stderr, "store through released heap handle\n");
        return 1;
    }
    if (offset >= heap->slots[slot].size) {
        return 1;
    }
    heap->slots[slot].data[offset] = value;
    return 0;
}

void heap_cleanup(heap_state *heap) {
    uint16_t slot;

    for (slot = 0; slot < heap->slot_count; slot++) {
        if (heap->slots[slot].owned) {
            free(heap->slots[slot].data);
        }
    }
    free(heap->slots);
    heap->slots = NULL;
}
