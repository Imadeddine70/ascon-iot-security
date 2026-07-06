#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include "AsconShort.h"

// Copie de ALL_RCS (idem que dans AsconShort.c)
static const uint64_t ALL_RCS[] = {
    0x0f0e0d0c0b0a0908ULL, 0x0706050403020100ULL,
    0x1716151413121110ULL, 0x1f1e1d1c1b1a1918ULL,
    0x2726252423222120ULL, 0x2f2e2d2c2b2a2928ULL,
    0x3736353433323130ULL, 0x3f3e3d3c3b3a3938ULL,
    0x4746454443424140ULL, 0x4f4e4d4c4b4a4948ULL,
    0x5756555453525150ULL, 0x5f5e5d5c5b5a5958ULL
};

// Proto des utilitaires déjà publiés par AsconShort.c
extern uint64_t mask_generator(const uint8_t*, const uint8_t*, int);
extern void apply_mask(uint64_t*, uint64_t);
extern uint64_t rotr_short(uint64_t, int);

// Nouvelle fonction de debug
void permutation_short_debug(
    uint64_t* state,
    int rounds,
    bool masked,
    const uint8_t* key,
    const uint8_t* nonce,
    bool debug
) {
    const uint64_t* rc_subset = &ALL_RCS[12 - rounds];
    for(int r = 0; r < rounds; r++) {
        uint64_t mask = 0;
        if (masked) {
            mask = mask_generator(key, nonce, r);
            apply_mask(state, mask);
        }
        state[2] ^= rc_subset[r];

        if (debug) {
            printf("  [DBG] Round %2d %s: state[0]=0x%016llx\n",
                   r,
                   masked ? "masked" : "plain ",
                   (unsigned long long)state[0]);
        }

        // ——— Copiez ici le « core » de la permutation Ascon-p (S-box + diffusion) ———
        // (identique à ce que fait AsconShort.c)
        uint64_t x0 = state[0], x1 = state[1],
                 x2 = state[2], x3 = state[3],
                 x4 = state[4];

        // S-box
        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        uint64_t t0 = (~x0) & x1;
        uint64_t t1 = (~x1) & x2;
        uint64_t t2 = (~x2) & x3;
        uint64_t t3 = (~x3) & x4;
        uint64_t t4 = (~x4) & x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;

        // Diffusion
        x0 ^= rotr_short(x0,19) ^ rotr_short(x0,28);
        x1 ^= rotr_short(x1,61) ^ rotr_short(x1,39);
        x2 ^= rotr_short(x2, 1) ^ rotr_short(x2, 6);
        x3 ^= rotr_short(x3,10) ^ rotr_short(x3,17);
        x4 ^= rotr_short(x4, 7) ^ rotr_short(x4,41);

        state[0]=x0; state[1]=x1; state[2]=x2;
        state[3]=x3; state[4]=x4;

        if (masked) {
            apply_mask(state, mask);
        }
    }
}

int main() {
    uint64_t state[5] = {0};
    uint8_t key[16]   = {0};
    uint8_t nonce[16] = {0};

    printf("== Debug Ascon-p Permutation ==\n");
    permutation_short_debug(state,
                            /*rounds=*/5,
                            /*masked=*/true,
                            key, nonce,
                            /*debug=*/true);
    return 0;
}
