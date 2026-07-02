CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := src/common.c src/directory.c src/scan.c src/decode.c src/parser.c src/main.c

.PHONY: all clean

all: miniarchive_vuln

miniarchive_vuln: $(SOURCES) include/miniarchive.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@

clean:
	rm -f miniarchive_vuln
	rm -rf miniarchive_vuln.dSYM
