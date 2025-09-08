CC = gcc
CFLAGS = -std=c99 -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -Wall -Wextra -Werror -Wno-unused-parameter -fno-asm

SRCS = server.c client.c
TARGETS = server client

all: $(TARGETS)

server: server.c sham.h
	$(CC) $(CFLAGS) -o $@ server.c

client: client.c sham.h
	$(CC) $(CFLAGS) -o $@ client.c

.PHONY: clean
clean:
	rm -f $(TARGETS) *.o
