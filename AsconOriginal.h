#ifndef ASCON_ORIGINAL_H
#define ASCON_ORIGINAL_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

// --- Function declarations ---
uint64_t rotr(uint64_t x, int n);
void pad(const uint8_t* block, size_t block_len, uint8_t* padded);
uint64_t bytes_to_u64(const uint8_t* bytes);
void u64_to_bytes(uint64_t x, uint8_t* bytes);
void permutation(uint64_t* state, int rounds);
int ascon_encrypt(const uint8_t* key, const uint8_t* nonce, 
                  const uint8_t* ad, size_t ad_len,
                  const uint8_t* plaintext, size_t pt_len,
                  uint8_t* ciphertext);
int ascon_decrypt(const uint8_t* key, const uint8_t* nonce,
                  const uint8_t* ad, size_t ad_len,
                  const uint8_t* ct_tag, size_t ct_tag_len,
                  uint8_t* plaintext);
void hex_to_bytes(const char* hex, uint8_t* bytes);
int test_vector(int count, const char* key_hex, const char* nonce_hex,
                const char* ad_hex, const char* pt_hex,
                const char* expected_ct_hex, const char* expected_tag_hex);
void run_tests(void);

#endif // ASCON_ORIGINAL_H 