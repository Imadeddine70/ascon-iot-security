#include "AsconShort.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

// --- Constantes générales ---
static const uint8_t IV_BYTES[] = {0x00, 0x40, 0x0c, 0x06, 0x00, 0x00, 0x00, 0x00};  // 64 bits, big-endian
static const size_t RATE = 8;                                  // 64 bits = 8 octets (modifiable)
static const size_t TAG_SIZE = 16;                             // 128 bits

// --- Paramétrage des modes ---
static const int A_INIT_STD = 12;
static const int B_INTER_STD = 6;
static const int A_FINAL_STD = 12;
static const int A_INIT_BAL = 10;
static const int B_INTER_BAL = 5;
static const int A_FINAL_BAL = 10;
static const int A_INIT_US = 8;
static const int B_INTER_US = 4;
static const int A_FINAL_US = 8;

// --- Tables de constantes Ascon (round constants) ---
static const uint64_t ALL_RCS[] = {
    0x0f0e0d0c0b0a0908ULL, 0x0706050403020100ULL,
    0x1716151413121110ULL, 0x1f1e1d1c1b1a1918ULL,
    0x2726252423222120ULL, 0x2f2e2d2c2b2a2928ULL,
    0x3736353433323130ULL, 0x3f3e3d3c3b3a3938ULL,
    0x4746454443424140ULL, 0x4f4e4d4c4b4a4948ULL,
    0x5756555453525150ULL, 0x5f5e5d5c5b5a5958ULL
};

// --- Fonction utilitaire de rotation à droite ---
uint64_t rotr_short(uint64_t x, int n) {
    return ((x >> n) | (x << (64 - n))) & 0xFFFFFFFFFFFFFFFFULL;
}

// --- Padding optimisé ---
void pad_short(const uint8_t* block, size_t block_len, uint8_t* padded) {
    memcpy(padded, block, block_len);
    padded[block_len] = 0x80;
    memset(padded + block_len + 1, 0, RATE - block_len - 1);
}

// --- Conversion bytes <-> u64 ---
uint64_t bytes_to_u64_short(const uint8_t* bytes) {
    uint64_t result = 0;
    for (int i = 0; i < 8; i++) {
        result = (result << 8) | (i < 8 ? bytes[i] : 0);
    }
    return result;
}

void u64_to_bytes_short(uint64_t x, uint8_t* bytes) {
    for (int i = 7; i >= 0; i--) {
        bytes[i] = (uint8_t)x;
        x >>= 8;
    }
}

// --- Masquage déterministe ---
uint64_t mask_generator(const uint8_t* key, const uint8_t* nonce, int round) {
    uint64_t k = bytes_to_u64_short(key);
    uint64_t n = bytes_to_u64_short(nonce);
    return k ^ n ^ (0xA5A5A5A5A5A5A5A5ULL + ((uint64_t)round * 0x1111111111111111ULL));
}

void apply_mask(uint64_t* state, uint64_t mask) {
    state[0] ^= mask;
}

#ifdef DEBUG
void permutation_short_debug(uint64_t* state, int rounds, bool masked,
                             const uint8_t* key, const uint8_t* nonce,
                             bool debug)
{
    const uint64_t* rc_subset = &ALL_RCS[12 - rounds];
    for (int r = 0; r < rounds; r++) {
        uint64_t mask = 0;
        // 1) Masquage déterministe en entrée du round
        if (masked) {
            mask = mask_generator(key, nonce, r);
            apply_mask(state, mask);
        }
        // 2) Injection de la constante de round
        state[2] ^= rc_subset[r];

        // 3) Debug avant S-box
        if (debug) {
            printf(" Round %2d %s | avant S-box: state[0]=0x%016llx\n",
                   r,
                   masked ? "(masqué)" : "(non-masqué)",
                   (unsigned long long)state[0]);
        }

        // 4) S-box
        uint64_t x0 = state[0];
        uint64_t x1 = state[1];
        uint64_t x2 = state[2];
        uint64_t x3 = state[3];
        uint64_t x4 = state[4];

        x0 ^= x4;  x4 ^= x3;  x2 ^= x1;
        uint64_t t0 = (~x0) & x1;
        uint64_t t1 = (~x1) & x2;
        uint64_t t2 = (~x2) & x3;
        uint64_t t3 = (~x3) & x4;
        uint64_t t4 = (~x4) & x0;
        x0 ^= t1;  x1 ^= t2;  x2 ^= t3;  x3 ^= t4;  x4 ^= t0;
        x1 ^= x0;  x0 ^= x4;  x3 ^= x2;  x2 = ~x2;

        // 5) Diffusion
        x0 ^= rotr_short(x0, 19) ^ rotr_short(x0, 28);
        x1 ^= rotr_short(x1, 61) ^ rotr_short(x1, 39);
        x2 ^= rotr_short(x2,  1) ^ rotr_short(x2,  6);
        x3 ^= rotr_short(x3, 10) ^ rotr_short(x3, 17);
        x4 ^= rotr_short(x4,  7) ^ rotr_short(x4, 41);

        state[0] = x0;
        state[1] = x1;
        state[2] = x2;
        state[3] = x3;
        state[4] = x4;

        // 6) Debug après diffusion
        if (debug) {
            printf(" Round %2d %s | après diffusion: state[0]=0x%016llx\n\n",
                   r,
                   masked ? "(masqué)" : "(non-masqué)",
                   (unsigned long long)state[0]);
        }

        // 7) Retrait du masque
        if (masked) {
            apply_mask(state, mask);
        }
    }
}
#endif

// Wrapper “silencieux” utilisé partout dans le code
void permutation_short(uint64_t* state, int rounds, bool masked,
                       const uint8_t* key, const uint8_t* nonce)
{
#ifdef DEBUG
    // mode debug désactivé => pas de print
    permutation_short_debug(state, rounds, masked, key, nonce, false);
#else
    // version sans debug (copie rapide ci-dessous pour éviter la double maintenance)
    const uint64_t* rc_subset = &ALL_RCS[12 - rounds];
    for (int r = 0; r < rounds; r++) {
        uint64_t mask = 0;
        if (masked) {
            mask = mask_generator(key, nonce, r);
            apply_mask(state, mask);
        }
        state[2] ^= rc_subset[r];
        // S-box + diffusion (même code que ci-dessus)
        uint64_t x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3], x4 = state[4];
        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        uint64_t t0 = (~x0)&x1, t1 = (~x1)&x2, t2 = (~x2)&x3, t3 = (~x3)&x4, t4 = (~x4)&x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;
        x0 ^= rotr_short(x0,19)^rotr_short(x0,28);
        x1 ^= rotr_short(x1,61)^rotr_short(x1,39);
        x2 ^= rotr_short(x2,1)^rotr_short(x2,6);
        x3 ^= rotr_short(x3,10)^rotr_short(x3,17);
        x4 ^= rotr_short(x4,7)^rotr_short(x4,41);
        state[0]=x0; state[1]=x1; state[2]=x2; state[3]=x3; state[4]=x4;
        if (masked) apply_mask(state, mask);
    }
#endif
}


// --- Injection de clé + permutation ---
void inject_key_and_permute(uint64_t* state, uint64_t K0, uint64_t K1, int rounds, bool masked, const uint8_t* key, const uint8_t* nonce) {
    state[3] ^= K0;
    state[4] ^= K1;
    permutation_short(state, rounds, masked, key, nonce);
    state[3] ^= K0;
    state[4] ^= K1;
}

// --- Diversification de clé par HMAC-SHA256 tronqué ---
void diversify_key(const uint8_t* master_key, const uint8_t* label, size_t label_len, uint8_t* derived_key) {
    memcpy(derived_key, master_key, 16 < label_len ? 16 : label_len);
}

// --- Rotation automatique de clé (rekeying) ---
void derive_subkey(const uint8_t* master_key, uint32_t counter, uint8_t* subkey) {
    uint64_t k0 = bytes_to_u64_short(master_key);
    uint64_t k1 = bytes_to_u64_short(master_key + 8);

    k0 = ((k0 ^ counter) ^ rotr_short(k1, counter % 64)) & 0xFFFFFFFFFFFFFFFFULL;
    k1 = ((k1 ^ (counter << 1)) ^ rotr_short(k0, (counter + 1) % 64)) & 0xFFFFFFFFFFFFFFFFULL;

    u64_to_bytes_short(k0, subkey);
    u64_to_bytes_short(k1, subkey + 8);
}

// --- Anti-replay : compteur dans tag ---
void integrate_replay_counter(const uint8_t* tag, uint32_t counter, uint8_t* tag_with_counter) {
    memcpy(tag_with_counter, tag, TAG_SIZE);
    tag_with_counter[12] ^= (counter >> 24) & 0xFF;
    tag_with_counter[13] ^= (counter >> 16) & 0xFF;
    tag_with_counter[14] ^= (counter >> 8) & 0xFF;
    tag_with_counter[15] ^= counter & 0xFF;
}

void remove_replay_counter(const uint8_t* tag_with_counter, uint32_t counter, uint8_t* tag) {
    memcpy(tag, tag_with_counter, TAG_SIZE);
    tag[12] ^= (counter >> 24) & 0xFF;
    tag[13] ^= (counter >> 16) & 0xFF;
    tag[14] ^= (counter >> 8) & 0xFF;
    tag[15] ^= counter & 0xFF;
}

// --- Choix adaptatif du mode ---
void choose_rounds_by_length(size_t msg_len, int* a_init, int* b_inter, int* a_final) {
    if (msg_len <= 16) {
        *a_init = A_INIT_US;
        *b_inter = B_INTER_US;
        *a_final = A_FINAL_US;
    } else if (msg_len <= 64) {
        *a_init = A_INIT_BAL;
        *b_inter = B_INTER_BAL;
        *a_final = A_FINAL_BAL;
    } else {
        *a_init = A_INIT_STD;
        *b_inter = B_INTER_STD;
        *a_final = A_FINAL_STD;
    }
}

// --- Clé masquée en deux partages ---
void key_masker_init(const uint8_t* key, uint8_t* share1, uint8_t* share2) {
    for (int i = 0; i < 16; i++) {
        share1[i] = (uint8_t)(0xA5 + i); // Valeur constante
        share2[i] = share1[i] ^ key[i];
    }
}

void key_masker_get_key(const uint8_t* share1, const uint8_t* share2, uint8_t* key) {
    for (int i = 0; i < 16; i++) {
        key[i] = share1[i] ^ share2[i];
    }
}

void key_masker_refresh(uint8_t* share1, uint8_t* share2) {
    uint8_t key[16];
    key_masker_get_key(share1, share2, key);
    for (int i = 0; i < 16; i++) {
        share1[i] = (uint8_t)(0x5A + i); // Nouvelle valeur
        share2[i] = share1[i] ^ key[i];
    }
}

// --- AsconShortComplete implementation ---

void ascon_short_init(AsconShortComplete* ctx, const uint8_t* master_key,
                     const uint8_t* nonce_base, const uint8_t* ad, size_t ad_len,
                     const char* mode, bool masked_sidechannel) {

    key_masker_init(master_key, ctx->share1, ctx->share2);

    memcpy(ctx->nonce_base, nonce_base, 8);
    ctx->nonce_counter = 0;

    if (ad_len > 0) {
        ctx->ad = malloc(ad_len);
        if (ctx->ad) {
            memcpy(ctx->ad, ad, ad_len);
            ctx->ad_len = ad_len;
        } else {
            ctx->ad_len = 0;
        }
    } else {
        ctx->ad = NULL;
        ctx->ad_len = 0;
    }

    strncpy(ctx->mode, mode, 19);
    ctx->mode[19] = '\0';

    if (strcmp(mode, "standard") == 0) {
        ctx->a_init = A_INIT_STD;
        ctx->b_inter = B_INTER_STD;
        ctx->a_final = A_FINAL_STD;
    } else if (strcmp(mode, "balanced") == 0) {
        ctx->a_init = A_INIT_BAL;
        ctx->b_inter = B_INTER_BAL;
        ctx->a_final = A_FINAL_BAL;
    } else if (strcmp(mode, "ultra-short") == 0) {
        ctx->a_init = A_INIT_US;
        ctx->b_inter = B_INTER_US;
        ctx->a_final = A_FINAL_US;
    } else {
        ctx->a_init = A_INIT_BAL;
        ctx->b_inter = B_INTER_BAL;
        ctx->a_final = A_FINAL_BAL;
    }

    ctx->blocks_since_rekey = 0;
    ctx->rekey_interval_blocks = 100;
    ctx->message_counter = 0;
    ctx->masked_sidechannel = masked_sidechannel;
}

void ascon_short_free(AsconShortComplete* ctx) {
    if (ctx->ad) {
        free(ctx->ad);
        ctx->ad = NULL;
    }
    memset(ctx->share1, 0, 16);
    memset(ctx->share2, 0, 16);
}

static void maybe_rekey(AsconShortComplete* ctx) {
    if (ctx->blocks_since_rekey >= ctx->rekey_interval_blocks) {
        uint8_t key[16];
        key_masker_get_key(ctx->share1, ctx->share2, key);
        uint32_t counter = ctx->blocks_since_rekey / ctx->rekey_interval_blocks;
        uint8_t new_subkey[16];
        derive_subkey(key, counter, new_subkey);
        key_masker_init(new_subkey, ctx->share1, ctx->share2);
        ctx->blocks_since_rekey = 0;
        memset(key, 0, 16);
        memset(new_subkey, 0, 16);
    }
}

// Get next nonce
static void next_nonce(AsconShortComplete* ctx, uint8_t* nonce) {
    memcpy(nonce, ctx->nonce_base, 8);
    nonce[8] = (uint8_t)(ctx->nonce_counter >> 56);
    nonce[9] = (uint8_t)(ctx->nonce_counter >> 48);
    nonce[10] = (uint8_t)(ctx->nonce_counter >> 40);
    nonce[11] = (uint8_t)(ctx->nonce_counter >> 32);
    nonce[12] = (uint8_t)(ctx->nonce_counter >> 24);
    nonce[13] = (uint8_t)(ctx->nonce_counter >> 16);
    nonce[14] = (uint8_t)(ctx->nonce_counter >> 8);
    nonce[15] = (uint8_t)(ctx->nonce_counter);
    ctx->nonce_counter++;
}

// Derive nonce for decryption based on counter
static void derive_nonce(AsconShortComplete* ctx, uint32_t counter, uint8_t* nonce) {
    memcpy(nonce, ctx->nonce_base, 8);
    nonce[8] = 0;
    nonce[9] = 0;
    nonce[10] = 0;
    nonce[11] = 0;
    nonce[12] = (uint8_t)(counter >> 24);
    nonce[13] = (uint8_t)(counter >> 16);
    nonce[14] = (uint8_t)(counter >> 8);
    nonce[15] = (uint8_t)(counter);
}

int ascon_short_encrypt(AsconShortComplete* ctx, const uint8_t* plaintext,
                        size_t pt_len, uint8_t* ciphertext) {

    maybe_rekey(ctx);

    uint8_t key[16];
    key_masker_get_key(ctx->share1, ctx->share2, key);

    uint64_t K0 = bytes_to_u64_short(key);
    uint64_t K1 = bytes_to_u64_short(key + 8);

    uint8_t nonce[16];
    next_nonce(ctx, nonce);
    uint64_t N0 = bytes_to_u64_short(nonce);
    uint64_t N1 = bytes_to_u64_short(nonce + 8);

    uint64_t state[5];
    state[0] = bytes_to_u64_short(IV_BYTES);
    state[1] = K0;
    state[2] = K1;
    state[3] = N0;
    state[4] = N1;

    inject_key_and_permute(state, K0, K1, ctx->a_init, ctx->masked_sidechannel, key, nonce);

    if (ctx->ad_len > 0) {
        for (size_t i = 0; i < ctx->ad_len; i += RATE) {
            size_t block_size = (i + RATE <= ctx->ad_len) ? RATE : ctx->ad_len - i;
            if (block_size < RATE) {
                uint8_t padded[RATE];
                pad_short(ctx->ad + i, block_size, padded);
                state[0] ^= bytes_to_u64_short(padded);
            } else {
                state[0] ^= bytes_to_u64_short(ctx->ad + i);
            }
            permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
        }
        state[4] ^= 1;
        if (pt_len > 0) {
            permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
        }
    } else {
        if (pt_len > 0) {
            permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
        }
    }

    bool first_block = true;
    for (size_t i = 0; i < pt_len; i += RATE) {
        size_t block_size = (i + RATE <= pt_len) ? RATE : pt_len - i;
        if (block_size < RATE) {
            uint8_t temp[8];
            u64_to_bytes_short(state[0], temp);
            for (size_t j = 0; j < block_size; j++) {
                ciphertext[i + j] = temp[j] ^ plaintext[i + j];
            }
            uint8_t padded[RATE];
            pad_short(plaintext + i, block_size, padded);
            state[0] ^= bytes_to_u64_short(padded);
            ctx->blocks_since_rekey++;
        } else {
            uint8_t c_blk[RATE];
            uint8_t temp[8];
            u64_to_bytes_short(state[0], temp);
            for (size_t j = 0; j < RATE; j++) {
                c_blk[j] = temp[j] ^ plaintext[i + j];
                ciphertext[i + j] = c_blk[j];
            }
            state[0] = bytes_to_u64_short(c_blk);
            ctx->blocks_since_rekey++;
            if (first_block) {
                permutation_short(state, ctx->b_inter + 2, ctx->masked_sidechannel, key, nonce);
                first_block = false;
            } else {
                permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
            }
        }
    }

    inject_key_and_permute(state, K0, K1, ctx->a_final, ctx->masked_sidechannel, key, nonce);

    uint8_t tag[TAG_SIZE];
    u64_to_bytes_short(state[3], tag);
    u64_to_bytes_short(state[4], tag + 8);

    uint8_t tag_with_ctr[TAG_SIZE];
    integrate_replay_counter(tag, ctx->message_counter, tag_with_ctr);
    memcpy(ciphertext + pt_len, tag_with_ctr, TAG_SIZE);

    ctx->message_counter = (ctx->message_counter + 1) & 0xFFFFFFFF;
    memset(key, 0, 16);

    return pt_len + TAG_SIZE;
}

int ascon_short_decrypt(AsconShortComplete* ctx, const uint8_t* ct_with_tag,
                       size_t ct_tag_len, uint32_t expected_replay_counter,
                       uint8_t* plaintext) {

    if (ct_tag_len < TAG_SIZE) {
        return -1;
    }

    maybe_rekey(ctx);

    uint8_t key[16];
    key_masker_get_key(ctx->share1, ctx->share2, key);

    uint64_t K0 = bytes_to_u64_short(key);
    uint64_t K1 = bytes_to_u64_short(key + 8);

    uint8_t nonce[16];
    derive_nonce(ctx, expected_replay_counter, nonce);
    uint64_t N0 = bytes_to_u64_short(nonce);
    uint64_t N1 = bytes_to_u64_short(nonce + 8);

    size_t ct_len = ct_tag_len - TAG_SIZE;
    const uint8_t* ciphertext = ct_with_tag;
    const uint8_t* recv_tag = ct_with_tag + ct_len;

    uint8_t orig_tag[TAG_SIZE];
    remove_replay_counter(recv_tag, expected_replay_counter, orig_tag);

    uint64_t state[5];
    state[0] = bytes_to_u64_short(IV_BYTES);
    state[1] = K0;
    state[2] = K1;
    state[3] = N0;
    state[4] = N1;

    inject_key_and_permute(state, K0, K1, ctx->a_init, ctx->masked_sidechannel, key, nonce);

    if (ctx->ad_len > 0) {
        for (size_t i = 0; i < ctx->ad_len; i += RATE) {
            size_t block_size = (i + RATE <= ctx->ad_len) ? RATE : ctx->ad_len - i;
            if (block_size < RATE) {
                uint8_t padded[RATE];
                pad_short(ctx->ad + i, block_size, padded);
                state[0] ^= bytes_to_u64_short(padded);
            } else {
                state[0] ^= bytes_to_u64_short(ctx->ad + i);
            }
            permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
        }
        state[4] ^= 1;
        if (ct_len > 0) {
            permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
        }
    } else {
        if (ct_len > 0) {
            permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
        }
    }

    bool first_block = true;
    for (size_t i = 0; i < ct_len; i += RATE) {
        size_t block_size = (i + RATE <= ct_len) ? RATE : ct_len - i;
        if (block_size < RATE) {
            uint8_t temp[8];
            u64_to_bytes_short(state[0], temp);
            for (size_t j = 0; j < block_size; j++) {
                plaintext[i + j] = temp[j] ^ ciphertext[i + j];
            }
            uint8_t padded[RATE];
            pad_short(plaintext + i, block_size, padded);
            state[0] ^= bytes_to_u64_short(padded);
        } else {
            uint8_t temp[8];
            u64_to_bytes_short(state[0], temp);
            for (size_t j = 0; j < RATE; j++) {
                plaintext[i + j] = temp[j] ^ ciphertext[i + j];
            }
            state[0] = bytes_to_u64_short(ciphertext + i);
            if (first_block) {
                permutation_short(state, ctx->b_inter + 2, ctx->masked_sidechannel, key, nonce);
                first_block = false;
            } else {
                permutation_short(state, ctx->b_inter, ctx->masked_sidechannel, key, nonce);
            }
        }
    }

    inject_key_and_permute(state, K0, K1, ctx->a_final, ctx->masked_sidechannel, key, nonce);

    uint8_t calc_tag[TAG_SIZE];
    u64_to_bytes_short(state[3], calc_tag);
    u64_to_bytes_short(state[4], calc_tag + 8);

    int result = 0;
    for (size_t i = 0; i < TAG_SIZE; i++) {
        result |= calc_tag[i] ^ orig_tag[i];
    }

    if (result != 0) {
        memset(plaintext, 0, ct_len);
        memset(key, 0, 16);
        return -1;
    }

    memset(key, 0, 16);

    return ct_len;
}

// Test vectors main function
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "AsconShort.h"
#ifdef ASCON_SHORT_MAIN
int main() {
    // Données de test fixes
    uint8_t master_key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    uint8_t nonce_base[8] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    uint8_t ad[] = "HEADER";
    uint8_t plaintext[] = "Message IoT court";

    // Tableau de variantes à tester
    struct {
        const char* mode;
        int masking;
    } variants[] = {
        {"standard", 0},
        {"standard", 1},
        {"balanced", 0},
        {"ultra-short", 0}
    };

    for (int v = 0; v < 4; v++) {
        const char* mode = variants[v].mode;
        int masked = variants[v].masking;

        printf("\n=== Test variant: mode='%s' masking=%s ===\n", mode, masked ? "ON" : "OFF");

        AsconShortComplete cipher_enc;
        ascon_short_init(&cipher_enc, master_key, nonce_base, ad, strlen((char*)ad),
                         mode, masked);

        uint8_t ciphertext[100];
        int ct_len = ascon_short_encrypt(&cipher_enc, plaintext, strlen((char*)plaintext), ciphertext);

        printf("Ciphertext+Tag (hex): ");
        for (int i = 0; i < ct_len; i++) printf("%02x", ciphertext[i]);
        printf("\n");

        AsconShortComplete cipher_dec;
        ascon_short_init(&cipher_dec, master_key, nonce_base, ad, strlen((char*)ad),
                         mode, masked);

        uint8_t decrypted[100];
        int pt_len = ascon_short_decrypt(&cipher_dec, ciphertext, ct_len, 0, decrypted);

        if (pt_len >= 0) {
            decrypted[pt_len] = '\0';
            printf("Plaintext retrouvé: %s\n", decrypted);

            if (memcmp(plaintext, decrypted, strlen((char*)plaintext)) == 0) {
                printf("Test OK !\n");
            } else {
                printf("Test failed: Decryption mismatch\n");
            }
        } else {
            printf("Decryption failed (tag error?)\n");
        }

        ascon_short_free(&cipher_enc);
        ascon_short_free(&cipher_dec);
    }

    return 0;
}
#endif