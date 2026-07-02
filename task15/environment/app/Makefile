CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := src/common.c src/tables.c src/kern.c src/parser.c src/main.c

.PHONY: all clean

all: minifont_vuln

minifont_vuln: $(SOURCES) include/minifont.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@

clean:
	rm -f minifont_vuln
	rm -rf minifont_vuln.dSYM
