CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11 -D_GNU_SOURCE
LDFLAGS ?= -pthread

SRC := $(wildcard src/*.c)
OBJ := $(SRC:.c=.o)

vless-ws-server: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

test: vless-ws-server
	python3 tests/test_client.py

clean:
	rm -f $(OBJ) vless-ws-server

.PHONY: test clean
