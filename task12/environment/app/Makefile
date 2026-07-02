CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := src/common.c src/index.c src/parser.c src/main.c

.PHONY: all clean

all: miniplist_vuln

miniplist_vuln: $(SOURCES) include/miniplist.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@

clean:
	rm -f miniplist_vuln
	rm -rf miniplist_vuln.dSYM
