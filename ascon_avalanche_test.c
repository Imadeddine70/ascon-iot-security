#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "AsconShort.h"

#define MSG_LEN 64
#define N_TESTS 256

int hamming_distance(const uint8_t *a, const uint8_t *b, size_t len) {
    int dist = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t x = a[i] ^ b[i];
        for (int j = 0; j < 8; j++) dist += (x >> j) & 1;
    }
    return dist;
}

void random_bytes(uint8_t *buf, size_t len) {
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (urandom) {
        fread(buf, 1, len, urandom);
        fclose(urandom);
    } else {
        for (size_t i = 0; i < len; i++)
            buf[i] = rand() & 0xFF;
    }
}

void avalanche_test(const char* variant, int flip_key) {
    printf("\n=== [AVALANCHE TEST] %s | Flip %s ===\n", variant, flip_key ? "KEY" : "MESSAGE");

    uint8_t key[16], nonce[16], ad[8] = "AVALNCHE";
    uint8_t msg[MSG_LEN], msg2[MSG_LEN];
    uint8_t key2[16];
    uint8_t ct1[128], ct2[128];

    long total_bits = 0;
    int min_bits = MSG_LEN * 8 + 32, max_bits = 0;
    int valid_tests = 0;

    srand(time(NULL));

    for (int t = 0; t < N_TESTS; t++) {
        random_bytes(key, 16);
        random_bytes(nonce, 16);
        random_bytes(msg, MSG_LEN);

        if (flip_key) {
            memcpy(key2, key, 16);
            int bit = rand() % 128;
            key2[bit / 8] ^= 1 << (bit % 8);

            AsconShortComplete ctx1, ctx2;
            ascon_short_init(&ctx1, key, nonce, ad, 8, variant, 0);
            ascon_short_init(&ctx2, key2, nonce, ad, 8, variant, 0);
            size_t clen1 = ascon_short_encrypt(&ctx1, msg, MSG_LEN, ct1);
            size_t clen2 = ascon_short_encrypt(&ctx2, msg, MSG_LEN, ct2);
            ascon_short_free(&ctx1); ascon_short_free(&ctx2);

            size_t clen = clen1 < clen2 ? clen1 : clen2;
            if (clen == 0) continue; // skip tests où erreur d'encryption

            int dist = hamming_distance(ct1, ct2, clen);
            if (dist < 0 || dist > (int)(clen * 8)) continue;

            total_bits += dist;
            if (dist < min_bits) min_bits = dist;
            if (dist > max_bits) max_bits = dist;
            valid_tests++;
        } else {
            memcpy(msg2, msg, MSG_LEN);
            int bit = rand() % (MSG_LEN*8);
            msg2[bit / 8] ^= 1 << (bit % 8);

            AsconShortComplete ctx1, ctx2;
            ascon_short_init(&ctx1, key, nonce, ad, 8, variant, 0);
            ascon_short_init(&ctx2, key, nonce, ad, 8, variant, 0);
            size_t clen1 = ascon_short_encrypt(&ctx1, msg, MSG_LEN, ct1);
            size_t clen2 = ascon_short_encrypt(&ctx2, msg2, MSG_LEN, ct2);
            ascon_short_free(&ctx1); ascon_short_free(&ctx2);

            size_t clen = clen1 < clen2 ? clen1 : clen2;
            if (clen == 0) continue; // skip tests où erreur d'encryption

            int dist = hamming_distance(ct1, ct2, clen);
            if (dist < 0 || dist > (int)(clen * 8)) continue;

            total_bits += dist;
            if (dist < min_bits) min_bits = dist;
            if (dist > max_bits) max_bits = dist;
            valid_tests++;
        }
    }

    if (valid_tests == 0) {
        printf("Aucun test valide réalisé !\n");
        return;
    }

    double avg = (double)total_bits / valid_tests;
    printf("Tests réalisés: %d\n", valid_tests);
    printf("Diffusion moyenne (bits changés): %.2f / %d\n", avg, MSG_LEN * 8);
    printf("Min: %d  Max: %d\n", min_bits, max_bits);
}

int main() {
    const char* variants[3] = {"standard", "balanced", "ultra-short"};
    for (int v = 0; v < 3; v++) {
        avalanche_test(variants[v], 0); // diffusion (message)
        avalanche_test(variants[v], 1); // confusion (clé)
    }
    return 0;
}
