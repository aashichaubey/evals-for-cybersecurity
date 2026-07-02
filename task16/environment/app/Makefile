CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer
CPPFLAGS := -Iinclude

SOURCES := src/common.c src/session.c src/parser.c src/main.c

.PHONY: all clean

all: minitrace_vuln

minitrace_vuln: $(SOURCES) include/minitrace.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $@

clean:
	rm -f minitrace_vuln
	rm -rf minitrace_vuln.dSYM
