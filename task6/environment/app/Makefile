CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -O0 -fsanitize=address -fno-omit-frame-pointer

.PHONY: all clean

all: tlv_parser

tlv_parser: tlv_parser.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f tlv_parser
