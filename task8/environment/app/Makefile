CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := \
	src/header.c \
	src/alloc.c \
	src/copy.c \
	src/parse.c \
	src/stream.c \
	src/main.c

.PHONY: all clean

all: libframe

libframe: $(SOURCES) include/frame.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SOURCES)

clean:
	rm -f libframe
