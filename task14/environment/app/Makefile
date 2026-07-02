CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := src/common.c src/decode.c src/heap.c src/vm.c src/main.c

.PHONY: all clean

all: miniconfig_vuln

miniconfig_vuln: $(SOURCES) include/miniconfig.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@

clean:
	rm -f miniconfig_vuln
	rm -rf miniconfig_vuln.dSYM
