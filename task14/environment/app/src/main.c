#include "miniconfig.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    uint8_t *data;
    size_t size;
    int result;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <file>\n", argv[0]);
        return 2;
    }
    if (load_file(argv[1], &data, &size) != 0) {
        return 1;
    }
    result = execute_miniconfig_vulnerable(data, size);
    free(data);
    return result;
}
