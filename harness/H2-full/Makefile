CC     = gcc
CFLAGS = -std=c99 -O2 -Wall -Wextra
ALG    = {alg}
SRC    = $(ALG).c

.PHONY: build test

build: $(SRC)
	$(CC) $(CFLAGS) -c $(SRC) -o $(ALG).o

test: build kat/test.c kat/vectors.h
	$(CC) $(CFLAGS) -I. -Ikat $(SRC) kat/test.c -o kat_test
	KAT_VERBOSITY=full ./kat_test
