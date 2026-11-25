#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "AsconShort.h"

// ==========================
// AFFICHAGE EMPREINTE RAM STRUCTURELLE
// ==========================
void print_structural_memory_usage() {
    printf("==== [STRUCTURAL MEMORY FOOTPRINT] ====\n");
    printf("AsconShortComplete      : %zu octets\n", sizeof(AsconShortComplete));
    printf("Etat interne (5 x u64)  : %zu octets\n", sizeof(uint64_t) * 5);
    printf("Buffer message (max)    : %d octets\n", 8192);
    printf("Buffer tag              : %d octets\n", 16);
    printf("TOTAL typique (hors process/stack/OS): ~%zu octets (%.2f KB)\n",
           sizeof(AsconShortComplete) + sizeof(uint64_t)*5 + 8192 + 16,
           (sizeof(AsconShortComplete) + sizeof(uint64_t)*5 + 8192 + 16) / 1024.0);
    printf("=======================================\n\n");
}

// ==========================
// Mesure RAM process
// ==========================
size_t get_ram_usage_kb() {
    FILE *f = fopen("/proc/self/statm", "r");
    long rss = 0;
    if (f) {
        long dummy;
        if (fscanf(f, "%ld %ld", &dummy, &rss) == 2) {
            fclose(f);
            long page_size_kb = sysconf(_SC_PAGESIZE) / 1024;
            return (size_t)(rss * page_size_kb);
        }
        fclose(f);
    }
    return 0;
}

// ==========================
// Chronométrage ultra-précis (nanosecondes)
uint64_t get_time_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

// ==========================
// Nonce random
void random_nonce(uint8_t *nonce, size_t len) {
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (urandom) {
        fread(nonce, 1, len, urandom);
        fclose(urandom);
    } else {
        srand(time(NULL) ^ getpid());
        for (size_t i = 0; i < len; i++) nonce[i] = rand() & 0xFF;
    }
}

typedef struct {
    int client_id;
    const char* variant;
    const char* sensor;
    float value_base;
    const char* unit;
} client_args_t;

void* client_thread(void* arg) {
    client_args_t *args = (client_args_t*)arg;
    int client_id = args->client_id;
    const char* variant = args->variant;
    const char* sensor = args->sensor;
    float value = args->value_base;
    const char* unit = args->unit;

    uint8_t key[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F};
    struct sockaddr_in serv_addr = {0};
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(5683);
    inet_pton(AF_INET, "127.0.0.1", &serv_addr.sin_addr);
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    size_t msg_sent = 0;
    double total_encrypt_ms = 0, min_encrypt_ms = 1e9, max_encrypt_ms = 0;
    double total_encrypt_us = 0, min_encrypt_us = 1e12, max_encrypt_us = 0;
    size_t ram_start_kb = get_ram_usage_kb();
    size_t ram_peak_kb = ram_start_kb;

    struct timeval start_tv, now_tv;
    gettimeofday(&start_tv, NULL);

    while (1) {
        gettimeofday(&now_tv, NULL);
        double elapsed = (now_tv.tv_sec - start_tv.tv_sec) + (now_tv.tv_usec - start_tv.tv_usec) / 1e6;
        if (elapsed > 60.0) break; // 1 minute

        // JSON à envoyer
        char json[128];
        snprintf(json, sizeof(json),
            "{\"client_id\":%d,\"variant\":\"%s\",\"sensor\":\"%s\",\"value\":%.2f,\"unit\":\"%s\"}",
            client_id, variant, sensor, value + (rand()%100)/100.0, unit);

        // Header CoAP
        uint8_t coap_header[4];
        coap_header[0] = 0x40;
        coap_header[1] = 0x02; // POST
        uint16_t msg_id = (uint16_t)(rand() & 0xFFFF);
        coap_header[2] = (msg_id >> 8) & 0xFF;
        coap_header[3] = (msg_id) & 0xFF;

        uint8_t nonce[16];
        random_nonce(nonce, 16);

        // --- Mesure d'encryption ULTRA-FIABLE ---
        uint64_t t1 = get_time_ns();
        uint8_t ciphertext[256];
        AsconShortComplete ctx;
        ascon_short_init(&ctx, key, nonce, coap_header, 4, variant, 0);
        size_t clen = ascon_short_encrypt(&ctx, (const uint8_t*)json, strlen(json), ciphertext);
        ascon_short_free(&ctx);
        uint64_t t2 = get_time_ns();

        double encrypt_us = (t2 - t1) / 1000.0;    // microsecondes
        double encrypt_ms = encrypt_us / 1000.0;   // millisecondes

        total_encrypt_ms += encrypt_ms;
        total_encrypt_us += encrypt_us;
        if (encrypt_ms < min_encrypt_ms) min_encrypt_ms = encrypt_ms;
        if (encrypt_ms > max_encrypt_ms) max_encrypt_ms = encrypt_ms;
        if (encrypt_us < min_encrypt_us) min_encrypt_us = encrypt_us;
        if (encrypt_us > max_encrypt_us) max_encrypt_us = encrypt_us;

        // Compose le message
        size_t total_len = 4 + 1 + 16 + clen;
        uint8_t *msg = malloc(total_len);
        memcpy(msg, coap_header, 4);
        msg[4] = 0xFF;
        memcpy(msg+5, nonce, 16);
        memcpy(msg+21, ciphertext, clen);

        sendto(sock, msg, total_len, 0, (struct sockaddr*)&serv_addr, sizeof(serv_addr));
        free(msg);
        msg_sent++;

        size_t ram_now = get_ram_usage_kb();
        if (ram_now > ram_peak_kb) ram_peak_kb = ram_now;

        printf("[Client %d][%s] msg=%zu | t_enc=%.3f ms (%.1f us) | RAM process=%zu KB | JSON=%s\n",
            client_id, variant, msg_sent, encrypt_ms, encrypt_us, ram_now, json);

        usleep(250*1000); // 250ms entre chaque message (env 4/sec)
    }

    size_t ram_end = get_ram_usage_kb();
    printf("\n[Client %d][%s] === BENCHMARK SUMMARY ===\n"
           "Messages sent: %zu\n"
           "Encryption time: avg=%.3f ms (%.1f us)  min=%.3f ms (%.1f us)  max=%.3f ms (%.1f us)\n"
           "RAM process: start=%zu KB | peak=%zu KB | end=%zu KB\n"
           "=========================\n",
           client_id, variant, msg_sent,
           total_encrypt_ms/(msg_sent?msg_sent:1), total_encrypt_us/(msg_sent?msg_sent:1),
           min_encrypt_ms, min_encrypt_us, max_encrypt_ms, max_encrypt_us,
           ram_start_kb, ram_peak_kb, ram_end);

    close(sock);
    pthread_exit(NULL);
}

int main(int argc, char *argv[]) {
    print_structural_memory_usage();

    if (argc != 2) {
        printf("Usage: %s [standard|balanced|ultra-short]\n", argv[0]);
        return 1;
    }
    const char *variant = argv[1];
    client_args_t arg;
    if (strcmp(variant, "standard") == 0)
        arg = (client_args_t){1, "standard", "temp", 23.5, "C"};
    else if (strcmp(variant, "balanced") == 0)
        arg = (client_args_t){2, "balanced", "humidity", 55.2, "%"};
    else if (strcmp(variant, "ultra-short") == 0)
        arg = (client_args_t){3, "ultra-short", "pressure", 1012.7, "hPa"};
    else {
        printf("Variant must be: standard, balanced, or ultra-short\n");
        return 1;
    }

    pthread_t t;
    pthread_create(&t, NULL, client_thread, &arg);
    pthread_join(t, NULL);

    printf("=== Client %s terminé ===\n", variant);
    return 0;
}

