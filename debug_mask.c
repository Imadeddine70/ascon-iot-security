// debug_mask.c
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

// ==== Constantes copiées depuis AsconShort.c ====
const uint8_t IV_BYTES[8] = {
    0x00,0x40,0x0c,0x06,0x00,0x00,0x00,0x00
};

const uint64_t ALL_RCS[12] = {
    0x0f0e0d0c0b0a0908ULL, 0x0706050403020100ULL,
    0x1716151413121110ULL, 0x1f1e1d1c1b1a1918ULL,
    0x2726252423222120ULL, 0x2f2e2d2c2b2a2928ULL,
    0x3736353433323130ULL, 0x3f3e3d3c3b3a3938ULL,
    0x4746454443424140ULL, 0x4f4e4d4c4b4a4948ULL,
    0x5756555453525150ULL, 0x5f5e5d5c5b5a5958ULL
};

enum {
    A_INIT_STD  = 12,
    B_INTER_STD = 6,
    A_FINAL_STD = 12
};
// ================================================

// Rotation à droite
static uint64_t rotr_short(uint64_t x, int n) {
    return (x >> n) | (x << (64 - n));
}

// Convertit 8 bytes big-endian → u64
static uint64_t bytes_to_u64_short(const uint8_t bytes[8]) {
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        r = (r << 8) | bytes[i];
    }
    return r;
}

// Générateur de masque déterministe (= clé ⊕ nonce ⊕ const par round)
static uint64_t mask_generator(const uint8_t key[16],
                               const uint8_t nonce[16],
                               int round)
{
    uint64_t k = bytes_to_u64_short(key);
    uint64_t n = bytes_to_u64_short(nonce);
    return k ^ n ^ (0xA5A5A5A5A5A5A5A5ULL + ((uint64_t)round * 0x1111111111111111ULL));
}

// Applique le masque (simple XOR sur state[0])
static void apply_mask(uint64_t state[5], uint64_t mask) {
    state[0] ^= mask;
}

// Permutation Ascon-p instrumentée (debug)  
// Affiche state[0] AVANT S-box à chaque round.
void permutation_debug(uint64_t state[5],
                       int rounds,
                       bool masked,
                       const uint8_t key[16],
                       const uint8_t nonce[16])
{
    const uint64_t *rc = &ALL_RCS[12 - rounds];
    for (int r = 0; r < rounds; r++) {
        uint64_t mask = 0;
        if (masked) {
            mask = mask_generator(key, nonce, r);
            apply_mask(state, mask);
        }

        // Inject round constant
        state[2] ^= rc[r];

        // ** Debug print avant S-box **
        printf("  [DBG] Round %2d %s | state[0]=0x%016llx\n",
               r,
               masked ? "masked" : "unmasked",
               (unsigned long long)state[0]);

        // --- S-box layer ---
        uint64_t x0 = state[0], x1 = state[1],
                 x2 = state[2], x3 = state[3],
                 x4 = state[4];

        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        uint64_t t0 = (~x0) & x1;
        uint64_t t1 = (~x1) & x2;
        uint64_t t2 = (~x2) & x3;
        uint64_t t3 = (~x3) & x4;
        uint64_t t4 = (~x4) & x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;

        // --- Linear diffusion layer ---
        x0 ^= rotr_short(x0, 19) ^ rotr_short(x0, 28);
        x1 ^= rotr_short(x1, 61) ^ rotr_short(x1, 39);
        x2 ^= rotr_short(x2, 1)  ^ rotr_short(x2, 6);
        x3 ^= rotr_short(x3, 10) ^ rotr_short(x3, 17);
        x4 ^= rotr_short(x4, 7)  ^ rotr_short(x4, 41);

        state[0]=x0; state[1]=x1; state[2]=x2;
        state[3]=x3; state[4]=x4;

        if (masked) {
            apply_mask(state, mask);
        }
    }
}

int main(void) {
    // Clé et nonce fixes pour démonstration
    uint8_t key[16] = {
      0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
      0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    uint8_t nonce[16] = {
      0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,
      0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00
    };

    // Prépare l'état initial = IV || K0 || K1 || N0 || N1
    uint64_t state0[5] = {
        bytes_to_u64_short(IV_BYTES),
        bytes_to_u64_short(key     +  0),
        bytes_to_u64_short(key     +  8),
        bytes_to_u64_short(nonce   +  0),
        bytes_to_u64_short(nonce   +  8)
    }, state1[5];

    printf("== Unmasked Ascon-p Permutation ==\n");
    memcpy(state1, state0, sizeof(state0));
    permutation_debug(state1, A_INIT_STD, false, key, nonce);

    printf("\n== Masked   Ascon-p Permutation ==\n");
    memcpy(state1, state0, sizeof(state0));
    permutation_debug(state1, A_INIT_STD, true,  key, nonce);

    return 0;
}
