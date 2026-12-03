CC     = gcc
CFLAGS = -std=c99 -O2 -Wall -Wextra
ALG    = {alg}
SRC    = $(ALG).c

.PHONY: build test bench

build: $(SRC)
	$(CC) $(CFLAGS) -c $(SRC) -o $(ALG).o

test: build kat/test.c kat/vectors.h
	$(CC) $(CFLAGS) -I. -Ikat $(SRC) kat/test.c -o kat_test
	KAT_VERBOSITY=mid ./kat_test

bench: build bench/bench.c bench/ref_$(ALG).c
	$(CC) -std=c99 -O3 -march=native -DALG=$(ALG) -I. -Ibench -D$(ALG)_key_expand=ref_$(ALG)_key_expand -D$(ALG)_encrypt_block=ref_$(ALG)_encrypt_block -D$(ALG)_decrypt_block=ref_$(ALG)_decrypt_block -c bench/ref_$(ALG).c -o bench/ref.o
	$(CC) -std=c99 -O3 -march=native -DALG=$(ALG) -DBENCH_MULTIBLOCK -I. -Ibench $(SRC) bench/bench.c bench/ref.o -o bench_bin
	./bench_bin
