#include "frame.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <parse|stream> <frame-file>\n", argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "parse") == 0) {
        return parse_frame_file(argv[2]);
    }

    if (strcmp(argv[1], "stream") == 0) {
        return stream_frame_file(argv[2]);
    }

    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
