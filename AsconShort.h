#ifndef ASCON_SHORT_H
#define ASCON_SHORT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

// Ascon Short structure
typedef struct {
    // Key masking
    uint8_t share1[16];
    uint8_t share2[16];

    // Nonce management
    uint8_t nonce_base[8];
    uint64_t nonce_counter;

    // Associated data
    uint8_t* ad;
    size_t ad_len;

    // Mode and rounds
    char mode[20];
    int a_init;
    int b_inter;
    int a_final;

    // State tracking
    uint32_t blocks_since_rekey;
    uint32_t rekey_interval_blocks;
    uint32_t message_counter;
    bool masked_sidechannel;
} AsconShortComplete;

// Function declarations
uint64_t rotr_short(uint64_t x, int n);
void pad_short(const uint8_t* block, size_t block_len, uint8_t* padded);
uint64_t bytes_to_u64_short(const uint8_t* bytes);
void u64_to_bytes_short(uint64_t x, uint8_t* bytes);
void apply_mask(uint64_t* state, uint64_t mask);
void permutation_short(uint64_t* state, int rounds, bool masked,
                      const uint8_t* key, const uint8_t* nonce);
void inject_key_and_permute(uint64_t* state, uint64_t K0, uint64_t K1, int rounds, bool masked,
                            const uint8_t* key, const uint8_t* nonce);
void diversify_key(const uint8_t* master_key, const uint8_t* label, size_t label_len, uint8_t* derived_key);
void derive_subkey(const uint8_t* master_key, uint32_t counter, uint8_t* subkey);
void integrate_replay_counter(const uint8_t* tag, uint32_t counter, uint8_t* tag_with_counter);
void remove_replay_counter(const uint8_t* tag_with_counter, uint32_t counter, uint8_t* tag);
void choose_rounds_by_length(size_t msg_len, int* a_init, int* b_inter, int* a_final);
void key_masker_init(const uint8_t* key, uint8_t* share1, uint8_t* share2);
void key_masker_get_key(const uint8_t* share1, const uint8_t* share2, uint8_t* key);
void key_masker_refresh(uint8_t* share1, uint8_t* share2);

void permutation_short_debug(
    uint64_t* state,
    int rounds,
    bool masked,
    const uint8_t* key,
    const uint8_t* nonce,
    bool debug
);

// AsconShortComplete functions
void ascon_short_init(AsconShortComplete* ctx, const uint8_t* master_key,
                      const uint8_t* nonce_base, const uint8_t* ad, size_t ad_len,
                      const char* mode, bool masked_sidechannel);
void ascon_short_free(AsconShortComplete* ctx);
int ascon_short_encrypt(AsconShortComplete* ctx, const uint8_t* plaintext,
                       size_t pt_len, uint8_t* ciphertext);
int ascon_short_decrypt(AsconShortComplete* ctx, const uint8_t* ct_with_tag,
                       size_t ct_tag_len, uint32_t expected_replay_counter,
                       uint8_t* plaintext);

#endif // ASCON_SHORT_H
