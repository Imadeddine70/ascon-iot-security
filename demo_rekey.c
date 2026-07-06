// demo_rekey_readable.c
#include <stdio.h>
#include <string.h>
#include "AsconShort.h"

// un nonce fixe (inutile ici)
static const uint8_t nonce_base[8] = {0,1,2,3,4,5,6,7};

int main() {
    // Clé maître fixe
    uint8_t master_key[16] = {
      0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
      0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
    };

    // Initialise le contexte
    AsconShortComplete ctx;
    ascon_short_init(&ctx,
                     master_key,
                     nonce_base,  // base du nonce
                     NULL, 0,     // pas d'AD
                     "standard",  // variante
                     0);          // pas de masquage

    // Pour démonstration, on rekey tous les 2 blocs
    ctx.rekey_interval_blocks = 2;

    // Récupère la première sous-clé
    uint8_t prev_subkey[16], cur_subkey[16];
    key_masker_get_key(ctx.share1, ctx.share2, prev_subkey);

    // Imprime l’en-tête du tableau
    printf("Iter | Rekeyed? | Subkey (hex)\n");
    printf("-----+----------+--------------------------------\n");

    // On chiffre 8 petits blocs et on regarde si la sous-clé change
    uint8_t dummy_pt = 0xAA, dummy_ct[17];
    for (int iter = 1; iter <= 8; iter++) {
        // on chiffre 1 octet (compte comme 1 bloc traité)
        ascon_short_encrypt(&ctx, &dummy_pt, 1, dummy_ct);

        // récupère la sous-clé courante
        key_masker_get_key(ctx.share1, ctx.share2, cur_subkey);

        // compare et signale un rekey
        int rekeyed = memcmp(prev_subkey, cur_subkey, 16) != 0;

        // affiche la ligne
        printf("%4d |   %s   | ", iter, rekeyed ? "YES" : " no");
        for (int i = 0; i < 16; i++) {
            printf("%02x", cur_subkey[i]);
        }
        printf("\n");

        // met à jour prev_subkey
        memcpy(prev_subkey, cur_subkey, 16);
    }

    ascon_short_free(&ctx);
    return 0;
}