CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

COMMON := src/common.c

.PHONY: all clean

all: minimng_vuln minimng_fixed

minimng_vuln: $(COMMON) src/vulnerable.c src/main_vuln.c include/minimng.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) src/vulnerable.c src/main_vuln.c -o $@

minimng_fixed: $(COMMON) src/fixed.c src/main_fixed.c include/minimng.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) src/fixed.c src/main_fixed.c -o $@

clean:
	rm -f minimng_vuln minimng_fixed
	rm -rf minimng_vuln.dSYM minimng_fixed.dSYM
