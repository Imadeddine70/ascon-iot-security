#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "AsconShort.h"

#define MAX_SEEN 1024

// Stocke les nonces déjà vus
static uint8_t seen_nonces[MAX_SEEN][16];
static size_t seen_count = 0;

// Vérifie si un nonce a déjà été vu
int is_replay(const uint8_t *nonce) {
    for (size_t i = 0; i < seen_count; i++) {
        if (memcmp(seen_nonces[i], nonce, 16) == 0)
            return 1;
    }
    return 0;
}

// Ajoute un nouveau nonce à la liste
void add_nonce(const uint8_t *nonce) {
    if (seen_count < MAX_SEEN) {
        memcpy(seen_nonces[seen_count++], nonce, 16);
    }
}

int main() {
    uint8_t key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
    };

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {0}, cli;
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(5683);
    addr.sin_addr.s_addr = INADDR_ANY;
    bind(sock, (struct sockaddr*)&addr, sizeof(addr));

    printf("[SERVER] Listening on UDP port 5683...\n");

    while (1) {
        uint8_t buf[512];
        socklen_t len = sizeof(cli);
        ssize_t r = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&cli, &len);
        if (r < 4+1+16+16) { 
            printf("[SERVER] Packet too short\n"); 
            continue; 
        }

        uint8_t *coap_hdr = buf;
        if (buf[4] != 0xFF) {
            printf("[SERVER] Missing payload marker\n");
            continue;
        }
        uint8_t *nonce = buf + 5;
        uint8_t *ct = buf + 21;
        size_t ct_len = r - 21;

        if (is_replay(nonce)) {
            printf("[SERVER] Replay detected! Nonce = ");
            for (int i=0;i<16;i++) printf("%02x", nonce[i]);
            printf("\n");
            continue;
        }
        add_nonce(nonce);

        // Déchiffrement
        uint8_t pt[256];
        AsconShortComplete ctx;
        ascon_short_init(&ctx, key, nonce, coap_hdr, 4, "standard", 0);
        int pt_len = ascon_short_decrypt(&ctx, ct, ct_len, 0, pt);
        ascon_short_free(&ctx);

        if (pt_len < 0) {
            printf("[SERVER] Decryption failed (tag mismatch)\n");
        } else {
            pt[pt_len] = '\0';
            printf("[SERVER] Decrypted: %s\n", pt);
        }
    }

    close(sock);
    return 0;
}
