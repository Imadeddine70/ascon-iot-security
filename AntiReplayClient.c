#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include "AsconShort.h"

#define TOTAL_MSGS 12

int main() {
    uint8_t key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
    };

    // On gardera en mémoire  tous les paquets envoyés
    uint8_t *packets[TOTAL_MSGS];
    size_t   lengths[TOTAL_MSGS];

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in serv = {0};
    serv.sin_family = AF_INET;
    serv.sin_port   = htons(5683);
    inet_pton(AF_INET, "127.0.0.1", &serv.sin_addr);

    // Scénario : on envoie 12 messages, mais à i=5 et i=10 on rejoue un ancien
    int replay_src[] = {2, 6};   // on rejoue le 3ᵉ puis le 7ᵉ
    int replay_at[]  = {5, 10};

    for (int i = 0; i < TOTAL_MSGS; i++) {
        int is_replay = 0;
        for (int j = 0; j < 2; j++) {
            if (i == replay_at[j]) {
                // on réutilise le même paquet que packets[replay_src[j]]
                packets[i] = packets[ replay_src[j] ];
                lengths[i] = lengths[ replay_src[j] ];
                printf("[CLIENT] #%02d REPLAY packet #%02d\n", i, replay_src[j]);
                is_replay = 1;
                break;
            }
        }
        if (!is_replay) {
            // Préparation d'un nouveau message JSON fixe
            const char *json = "{\"demo\":\"anti-replay\"}";
            uint8_t coap[4] = { 0x40, 0x02, 0x00, (uint8_t)i };
            uint8_t nonce[16];
            for (int b=0;b<16;b++) nonce[b] = rand() & 0xFF;

            // Chiffrement Ascon
            AsconShortComplete ctx;
            ascon_short_init(&ctx, key, nonce, coap, 4, "standard", 0);
            uint8_t ct[256];
            size_t clen = ascon_short_encrypt(&ctx, (uint8_t*)json, strlen(json), ct);
            ascon_short_free(&ctx);

            // Construction du paquet
            size_t total = 4 + 1 + 16 + clen;
            packets[i] = malloc(total);
            lengths[i] = total;
            memcpy(packets[i],   coap,       4);
            packets[i][4] = 0xFF;
            memcpy(packets[i]+5, nonce,     16);
            memcpy(packets[i]+21, ct,    clen);

            printf("[CLIENT] #%02d NEW   nonce=", i);
            for (int b=0;b<16;b++) printf("%02x", nonce[b]);
            printf("\n");
        }

        // Envoi
        sendto(sock, packets[i], lengths[i], 0, (struct sockaddr*)&serv, sizeof(serv));
        usleep(200*1000);
    }

    printf("[CLIENT] Done.\n");
    close(sock);
    return 0;
}
