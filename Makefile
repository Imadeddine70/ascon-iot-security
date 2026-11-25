# Makefile - ASCON-Short / ASCON-128
CC      = gcc
CFLAGS  = -O2 -Wall -std=c99 -D_DEFAULT_SOURCE
LDLIBS  = -lm

all: test_original test_ascon test_avalanche server_coap_ascon client_coap_ascon

# Implémentation de référence Ascon-128 + vecteurs de test
test_original: AsconOriginal.c
	$(CC) $(CFLAGS) -DASCON_ORIGINAL_MAIN -o $@ $< $(LDLIBS)

# Variante expérimentale ASCON-Short (tests aller-retour intégrés)
test_ascon: AsconShort.c hex_utils.c
	$(CC) $(CFLAGS) -DASCON_SHORT_MAIN -o $@ $^ $(LDLIBS)

test_avalanche: ascon_avalanche_test.c AsconShort.c hex_utils.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

server_coap_ascon: server_coap_ascon.c AsconShort.c hex_utils.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

client_coap_ascon: client_coap_ascon.c AsconShort.c hex_utils.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

# Vérification de conformité d'AsconOriginal.c (voir tests/)
test_cross: tests/test_cross.c AsconOriginal.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test: test_original test_cross
	./test_original
	./test_cross | python3 tests/ascon_ref.py cross
	python3 tests/ascon_ref.py kat

clean:
	rm -f test_original test_cross test_ascon test_avalanche server_coap_ascon client_coap_ascon *.o *.csv

.PHONY: all test clean
