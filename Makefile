# --- Simple Makefile for AsconShort Benchmark ---

CC = gcc
CFLAGS = -O2 -Wall -pthread -std=c99 -lrt -lm
# All source files needed for both server and client
SRC_COMMON = AsconShort.c AsconSelector.c hex_utils.c

# Server benchmark target
server_asconshort_benchmark: server_asconshort_benchmark.c $(SRC_COMMON)
	$(CC) $(CFLAGS) -o $@ $^

# Client benchmark target
client_asconshort_benchmark: client_asconshort_benchmark.c $(SRC_COMMON)
	$(CC) $(CFLAGS) -o $@ $^

# ======= NEW: CoAP+ASCON targets =======

# CoAP Client
client_coap_ascon: client_coap_ascon.c AsconShort.c hex_utils.c
	$(CC) $(CFLAGS) -o $@ client_coap_ascon.c AsconShort.c hex_utils.c

# CoAP Server
server_coap_ascon: server_coap_ascon.c AsconShort.c hex_utils.c
	$(CC) $(CFLAGS) -o $@ server_coap_ascon.c AsconShort.c hex_utils.c

# =======================================

# Clean target to remove binaries and CSVs
clean:
	rm -f server_asconshort_benchmark client_asconshort_benchmark \
          server_coap_ascon client_coap_ascon *.o *.csv

.PHONY: clean

