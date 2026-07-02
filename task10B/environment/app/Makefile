CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := src/common.c src/decode.c src/render.c src/vulnerable.c src/main_vuln.c

.PHONY: all clean

all: minimng_vuln

minimng_vuln: $(SOURCES) include/minimng.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@

clean:
	rm -f minimng_vuln
	rm -rf minimng_vuln.dSYM
