#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "AsconShort.h"

// Extrait la valeur de "variant":"..." d'un JSON minimal (aucune lib externe)
void extract_variant(const char* json, char* variant, size_t max_len) {
    const char *pos = strstr(json, "\"variant\":\"");
    if (!pos) { strncpy(variant, "standard", max_len); return; }
    pos += strlen("\"variant\":\"");
    size_t i = 0;
    while (*pos && *pos != '"' && i < max_len-1) {
        variant[i++] = *pos++;
    }
    variant[i] = 0;
}

int main() {
    uint8_t key[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F};

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {0}, cli_addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5683);
    addr.sin_addr.s_addr = INADDR_ANY;
    bind(sock, (struct sockaddr*)&addr, sizeof(addr));

    printf("[SERVER] En attente sur le port 5683...\n");

    while (1) {
        uint8_t buf[512];
        socklen_t len = sizeof(cli_addr);
        ssize_t received = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&cli_addr, &len);
        if (received < 4 + 1 + 16 + 16) { printf("[SERVER] Paquet trop court\n"); continue; }

        uint8_t *coap_header = buf;
        if (buf[4] != 0xFF) { printf("[SERVER] Marker payload absent\n"); continue; }
        uint8_t *nonce = buf + 5;
        uint8_t *ct = buf + 21;
        size_t ct_len = received - 21;

        uint8_t plaintext[256];
        AsconShortComplete ctx;
        // On ne connait la variante qu'après déchiffrement !
        // On tente toutes les variantes (standard/balanced/ultra-short), la première qui marche est la bonne
        const char* variants[3] = {"standard", "balanced", "ultra-short"};
        int pt_len = -1;
        char variant_detected[32] = "?";
        for (int i=0; i<3; i++) {
            ascon_short_init(&ctx, key, nonce, coap_header, 4, variants[i], 0);
            pt_len = ascon_short_decrypt(&ctx, ct, ct_len, 0, plaintext);
            ascon_short_free(&ctx);
            if (pt_len >= 0) {
                strncpy(variant_detected, variants[i], sizeof(variant_detected)-1);
                break;
            }
        }
        if (pt_len < 0) {
            printf("[SERVER] Erreur de déchiffrement pour toutes les variantes\n");
            continue;
        }
        plaintext[pt_len] = '\0';

        // On peut extraire la variante du JSON pour vérif
        char variant_from_json[32];
        extract_variant((char*)plaintext, variant_from_json, sizeof(variant_from_json));
        printf("[SERVER] Message reçu & déchiffré : %s | Variant utilisé: %s (JSON: %s)\n", plaintext, variant_detected, variant_from_json);
    }

    close(sock);
    return 0;
}
