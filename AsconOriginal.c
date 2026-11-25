#include "AsconOriginal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

// --- Paramètres Ascon-128 (spécification v1.2, finaliste puis vainqueur CAESAR/NIST LWC) ---
// Attention : ce n'est PAS l'Ascon-AEAD128 de NIST SP 800-232 (IV, débit et conventions d'octets différents).
// IV = k || r || a || b = 0x80 || 0x40 || 0x0c || 0x06 || 32 bits à zéro
static const uint8_t IV_BYTES[] = {0x80, 0x40, 0x0c, 0x06, 0x00, 0x00, 0x00, 0x00};
static const size_t RATE = 8;                                    // r = 64 bits = 8 octets
static const size_t TAG_SIZE = 16;                               // 128 bits

// Tours : a = 12 (init/final), b = 6 (intermédiaires)
static const int INIT_ROUNDS = 12;
static const int MID_ROUNDS = 6;
static const int FINAL_ROUNDS = 12;

// Constantes de tour d'Ascon : 0xf0, 0xe1, ..., 0x4b (12 tours). Une permutation à a tours
// utilise les a dernières, d'où l'indice 12 - a + r.
static const uint64_t ROUND_CONSTANTS[] = {
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b
};

// Rotation à droite
uint64_t rotr(uint64_t x, int n) {
    return ((x >> n) | (x << (64 - n))) & 0xFFFFFFFFFFFFFFFFULL;
}

// Padding
void pad(const uint8_t* block, size_t block_len, uint8_t* padded) {
    memcpy(padded, block, block_len);
    padded[block_len] = 0x80;
    memset(padded + block_len + 1, 0, RATE - block_len - 1);
}

// Conversion bytes -> uint64_t
uint64_t bytes_to_u64(const uint8_t* bytes) {
    uint64_t result = 0;
    // Python: int.from_bytes(b.ljust(8, b"\x00"), 'big')
    for (int i = 0; i < 8; i++) {
        result = (result << 8) | (i < 8 ? bytes[i] : 0);
    }
    return result;
}

// Conversion uint64_t -> bytes
void u64_to_bytes(uint64_t x, uint8_t* bytes) {
    // Python: x.to_bytes(8, 'big')
    for (int i = 7; i >= 0; i--) {
        bytes[i] = (uint8_t)x;
        x >>= 8;
    }
}

// Permutation
void permutation(uint64_t* state, int rounds) {
    for (int r = 0; r < rounds; r++) {
        // Get the round constant for this round - fixed indexing
        uint64_t rc = ROUND_CONSTANTS[12 - rounds + r];
        
        // Add round constant
        state[2] ^= rc;
        
        // Get state variables
        uint64_t x0 = state[0];
        uint64_t x1 = state[1];
        uint64_t x2 = state[2];
        uint64_t x3 = state[3];
        uint64_t x4 = state[4];
        
        // Substitution layer
        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        uint64_t t0 = (~x0) & x1;
        uint64_t t1 = (~x1) & x2;
        uint64_t t2 = (~x2) & x3;
        uint64_t t3 = (~x3) & x4;
        uint64_t t4 = (~x4) & x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2 & 0xFFFFFFFFFFFFFFFFULL;
        
        // Linear diffusion
        x0 ^= rotr(x0, 19) ^ rotr(x0, 28);
        x1 ^= rotr(x1, 61) ^ rotr(x1, 39);
        x2 ^= rotr(x2, 1)  ^ rotr(x2, 6);
        x3 ^= rotr(x3, 10) ^ rotr(x3, 17);
        x4 ^= rotr(x4, 7)  ^ rotr(x4, 41);
        
        // Update state
        state[0] = x0;
        state[1] = x1;
        state[2] = x2;
        state[3] = x3;
        state[4] = x4;
    }
}

// Ascon Encryption
int ascon_encrypt(const uint8_t* key, const uint8_t* nonce, 
                 const uint8_t* ad, size_t ad_len,
                 const uint8_t* plaintext, size_t pt_len,
                 uint8_t* ciphertext) {
    
    // Check parameters
    if (key == NULL || nonce == NULL || 
        (ad_len > 0 && ad == NULL) || 
        (pt_len > 0 && plaintext == NULL) || 
        ciphertext == NULL) {
        return -1; // Invalid parameters
    }
    
    uint64_t K0 = bytes_to_u64(key);
    uint64_t K1 = bytes_to_u64(key + 8);
    uint64_t N0 = bytes_to_u64(nonce);
    uint64_t N1 = bytes_to_u64(nonce + 8);

    // 1. Initialisation
    uint64_t state[5];
    state[0] = bytes_to_u64(IV_BYTES);
    state[1] = K0;
    state[2] = K1;
    state[3] = N0;
    state[4] = N1;
    
    permutation(state, INIT_ROUNDS);
    state[3] ^= K0;
    state[4] ^= K1;

    // 2. Absorption AD
    if (ad_len > 0) {
        for (size_t i = 0; i < ad_len; i += RATE) {
            size_t block_size = (i + RATE <= ad_len) ? RATE : ad_len - i;
            
            if (block_size < RATE) {
                uint8_t padded[RATE];
                pad(ad + i, block_size, padded);
                state[0] ^= bytes_to_u64(padded);
            } else {
                state[0] ^= bytes_to_u64(ad + i);
            }
            
            permutation(state, MID_ROUNDS);
        }
        // Le standard impose toujours un bloc de bourrage : si la longueur est un
        // multiple du débit, il faut absorber un bloc 0x80 00..00 supplémentaire.
        if (ad_len % RATE == 0) {
            state[0] ^= 0x8000000000000000ULL;
            permutation(state, MID_ROUNDS);
        }
    }
    
    // Séparation de domaine
    state[4] ^= 1;
    
    // 3. Chiffrement
    for (size_t i = 0; i < pt_len; i += RATE) {
        size_t block_size = (i + RATE <= pt_len) ? RATE : pt_len - i;
        
        if (block_size < RATE) {
            // Last partial block
            uint8_t temp[8];
            u64_to_bytes(state[0], temp);
            
            // XOR and copy to output
            for (size_t j = 0; j < block_size; j++) {
                ciphertext[i + j] = temp[j] ^ plaintext[i + j];
            }
            
            // Update state with padded plaintext
            uint8_t padded[RATE];
            pad(plaintext + i, block_size, padded);
            state[0] ^= bytes_to_u64(padded);
        } else {
            // Full block
            state[0] ^= bytes_to_u64(plaintext + i);
            u64_to_bytes(state[0], ciphertext + i);
            
            // Un bloc de bourrage suit toujours le dernier bloc complet : on permute donc ici aussi.
            permutation(state, MID_ROUNDS);
        }
    }

    // Bourrage du dernier bloc : si pt_len est un multiple du débit (y compris 0),
    // le dernier bloc est vide et reçoit 0x80 (le dernier bloc partiel a déjà été bourré ci-dessus).
    if (pt_len % RATE == 0) {
        state[0] ^= 0x8000000000000000ULL;
    }

    // 4. Finalisation
    state[1] ^= K0;
    state[2] ^= K1;
    permutation(state, FINAL_ROUNDS);
    state[3] ^= K0;
    state[4] ^= K1;
    
    // Append tag
    u64_to_bytes(state[3], ciphertext + pt_len);
    u64_to_bytes(state[4], ciphertext + pt_len + 8);

    return pt_len + TAG_SIZE; // Return total length
}

// Ascon Decryption
int ascon_decrypt(const uint8_t* key, const uint8_t* nonce,
                 const uint8_t* ad, size_t ad_len,
                 const uint8_t* ct_tag, size_t ct_tag_len,
                 uint8_t* plaintext) {
    
    // Check parameters
    if (key == NULL || nonce == NULL || 
        (ad_len > 0 && ad == NULL) || 
        ct_tag == NULL || ct_tag_len < TAG_SIZE || 
        plaintext == NULL) {
        return -1; // Invalid parameters
    }
    
    size_t ct_len = ct_tag_len - TAG_SIZE;
    const uint8_t* ciphertext = ct_tag;
    const uint8_t* tag = ct_tag + ct_len;
    
    uint64_t K0 = bytes_to_u64(key);
    uint64_t K1 = bytes_to_u64(key + 8);
    uint64_t N0 = bytes_to_u64(nonce);
    uint64_t N1 = bytes_to_u64(nonce + 8);

    // 1. Initialisation
    uint64_t state[5];
    state[0] = bytes_to_u64(IV_BYTES);
    state[1] = K0;
    state[2] = K1;
    state[3] = N0;
    state[4] = N1;
    
    permutation(state, INIT_ROUNDS);
    state[3] ^= K0;
    state[4] ^= K1;

    // 2. Absorption AD
    if (ad_len > 0) {
        for (size_t i = 0; i < ad_len; i += RATE) {
            size_t block_size = (i + RATE <= ad_len) ? RATE : ad_len - i;
            
            if (block_size < RATE) {
                uint8_t padded[RATE];
                pad(ad + i, block_size, padded);
                state[0] ^= bytes_to_u64(padded);
            } else {
                state[0] ^= bytes_to_u64(ad + i);
            }
            
            permutation(state, MID_ROUNDS);
        }
        // Le standard impose toujours un bloc de bourrage : si la longueur est un
        // multiple du débit, il faut absorber un bloc 0x80 00..00 supplémentaire.
        if (ad_len % RATE == 0) {
            state[0] ^= 0x8000000000000000ULL;
            permutation(state, MID_ROUNDS);
        }
    }
    
    // Séparation de domaine
    state[4] ^= 1;
    
    // 3. Déchiffrement
    for (size_t i = 0; i < ct_len; i += RATE) {
        size_t block_size = (i + RATE <= ct_len) ? RATE : ct_len - i;
        
        if (block_size < RATE) {
            // Last partial block
            uint8_t temp[8];
            u64_to_bytes(state[0], temp);
            
            // XOR and copy to output
            for (size_t j = 0; j < block_size; j++) {
                plaintext[i + j] = temp[j] ^ ciphertext[i + j];
            }
            
            // Update state with padded plaintext
            uint8_t padded[RATE];
            pad(plaintext + i, block_size, padded);
            state[0] ^= bytes_to_u64(padded);
        } else {
            // Full block
            uint8_t temp[8];
            u64_to_bytes(state[0], temp);
            
            // Decrypt and store plaintext
            for (size_t j = 0; j < RATE; j++) {
                plaintext[i + j] = temp[j] ^ ciphertext[i + j];
            }
            
            // Update state with ciphertext
            state[0] = bytes_to_u64(ciphertext + i);
            
            // Un bloc de bourrage suit toujours le dernier bloc complet : on permute donc ici aussi.
            permutation(state, MID_ROUNDS);
        }
    }

    // Même règle de bourrage qu'au chiffrement
    if (ct_len % RATE == 0) {
        state[0] ^= 0x8000000000000000ULL;
    }

    // 4. Vérification du tag
    state[1] ^= K0;
    state[2] ^= K1;
    permutation(state, FINAL_ROUNDS);
    state[3] ^= K0;
    state[4] ^= K1;
    
    // Compute expected tag
    uint8_t calc_tag[TAG_SIZE];
    u64_to_bytes(state[3], calc_tag);
    u64_to_bytes(state[4], calc_tag + 8);
    
    // Constant-time comparison
    int result = 0;
    for (size_t i = 0; i < TAG_SIZE; i++) {
        result |= calc_tag[i] ^ tag[i];
    }
    
    if (result != 0) {
        // Secure erase of plaintext on tag verification failure
        memset(plaintext, 0, ct_len);
        return -1;  // Invalid tag
    }

    return ct_len; // Return plaintext length
}

// Convert hex string to bytes
void hex_to_bytes(const char* hex, uint8_t* bytes) {
    size_t len = strlen(hex);
    for (size_t i = 0; i < len; i += 2) {
        char byte_str[3] = {hex[i], hex[i+1], '\0'};
        bytes[i/2] = (uint8_t)strtol(byte_str, NULL, 16);
    }
}

// Test vector validation
int test_vector(int count, const char* key_hex, const char* nonce_hex,
               const char* ad_hex, const char* pt_hex,
               const char* expected_ct_hex, const char* expected_tag_hex) {
    
    uint8_t key[16];
    uint8_t nonce[16];
    uint8_t* ad = NULL;
    size_t ad_len = 0;
    uint8_t* pt = NULL;
    size_t pt_len = 0;
    uint8_t* expected_ct = NULL;
    size_t expected_ct_len = 0;
    uint8_t expected_tag[16];
    
    // Convert inputs from hex
    hex_to_bytes(key_hex, key);
    hex_to_bytes(nonce_hex, nonce);
    
    // Associated data
    ad_len = strlen(ad_hex) / 2;
    if (ad_len > 0) {
        ad = (uint8_t*)malloc(ad_len);
        hex_to_bytes(ad_hex, ad);
    }
    
    // Plaintext
    pt_len = strlen(pt_hex) / 2;
    if (pt_len > 0) {
        pt = (uint8_t*)malloc(pt_len);
        hex_to_bytes(pt_hex, pt);
    }
    
    // Expected ciphertext
    expected_ct_len = strlen(expected_ct_hex) / 2;
    if (expected_ct_len > 0) {
        expected_ct = (uint8_t*)malloc(expected_ct_len);
        hex_to_bytes(expected_ct_hex, expected_ct);
    }
    
    // Expected tag
    hex_to_bytes(expected_tag_hex, expected_tag);
    
    // Encrypt
    uint8_t* ct_tag = (uint8_t*)malloc(pt_len + TAG_SIZE);
    ascon_encrypt(key, nonce, ad, ad_len, pt, pt_len, ct_tag);
    
    // Extract ciphertext and tag
    uint8_t* ct = ct_tag;
    uint8_t* tag = ct_tag + pt_len;
    
    // Check results
    int ok = 1;
    
    // Compare ciphertext
    if (expected_ct_len > 0) {
        for (size_t i = 0; i < expected_ct_len; i++) {
            if (ct[i] != expected_ct[i]) {
                ok = 0;
                break;
            }
        }
    }
    
    // Compare tag
    for (size_t i = 0; i < TAG_SIZE; i++) {
        if (tag[i] != expected_tag[i]) {
            ok = 0;
            break;
        }
    }
    
    printf("Test vector %d: %s\n", count, ok ? "OK" : "FAIL");
    if (!ok) {
        printf("  Expected CT: ");
        for (size_t i = 0; i < expected_ct_len; i++) {
            printf("%02x", expected_ct[i]);
        }
        printf("\n  Got      CT: ");
        for (size_t i = 0; i < pt_len; i++) {
            printf("%02x", ct[i]);
        }
        printf("\n  Expected Tag: ");
        for (size_t i = 0; i < TAG_SIZE; i++) {
            printf("%02x", expected_tag[i]);
        }
        printf("\n  Got      Tag: ");
        for (size_t i = 0; i < TAG_SIZE; i++) {
            printf("%02x", tag[i]);
        }
        printf("\n");
    }
    
    // Test decryption
    uint8_t* decrypted = (uint8_t*)malloc(pt_len);
    int dec_len = ascon_decrypt(key, nonce, ad, ad_len, ct_tag, pt_len + TAG_SIZE, decrypted);
    
    // Verify decryption worked
    if (dec_len != (int)pt_len) {
        printf("  Decryption length mismatch: expected %zu, got %d\n", pt_len, dec_len);
        ok = 0;
    } else {
        for (size_t i = 0; i < pt_len; i++) {
            if (decrypted[i] != pt[i]) {
                printf("  Decryption content mismatch at position %zu\n", i);
                ok = 0;
                break;
            }
        }
    }
    
    // Free resources
    if (ad) free(ad);
    if (pt) free(pt);
    if (expected_ct) free(expected_ct);
    free(ct_tag);
    free(decrypted);
    
    return ok;
}

// Run all test vectors
int run_tests(void) {
    typedef struct {
        int count;
        const char* key_hex;
        const char* nonce_hex;
        const char* ad_hex;
        const char* pt_hex;
        const char* expected_ct_hex;
        const char* expected_tag_hex;
    } test_vector_t;
    
    // Vecteur 0 : KAT officiel de la soumission Ascon-128 à NIST LWC (Count = 1,
    // clé = nonce = 000102..0f, AD et message vides).
    // Vecteurs 1 à 4 : générés par l'implémentation de référence indépendante
    // tests/ascon_ref.py (écrite d'après la spécification), avec des longueurs qui
    // couvrent les cas limites de bourrage (blocs partiels, multiples de 8 octets, vide).
    test_vector_t vectors[] = {
        {0, "000102030405060708090a0b0c0d0e0f", "000102030405060708090a0b0c0d0e0f", "", "", "", "e355159f292911f794cb1432a0103a8a"},
        {1, "01010101010101010101010101010101", "02020202020202020202020202020202", "00", "0001", "05be", "6ed9439c62baca9264e63f2c2d38a633"},
        {2, "03030303030303030303030303030303", "04040404040404040404040404040404", "0001020304050607", "08090a0b0c0d0e0f", "056a7cb9c3dbc386", "fe6a7d5a1bae8da9e376b4b0f6f12bb5"},
        {3, "05050505050505050505050505050505", "06060606060606060606060606060606", "", "000102030405060708090a0b0c0d0e0f", "4ce9722fb57d9e407e409c85d79b5499", "956d2a3d22667699f1691694a9890c79"},
        {4, "07070707070707070707070707070707", "08080808080808080808080808080808", "000102", "000102030405060708090a", "44c3bd7f1736752bd13a1c", "d78004a57aef49ff5cfe2e1d1b94d87f"},
    };
    
    int all_ok = 1;
    for (size_t i = 0; i < sizeof(vectors)/sizeof(vectors[0]); i++) {
        test_vector_t* vec = &vectors[i];
        if (!test_vector(vec->count, vec->key_hex, vec->nonce_hex, vec->ad_hex, 
                         vec->pt_hex, vec->expected_ct_hex, vec->expected_tag_hex)) {
            all_ok = 0;
        }
    }
    
    printf("\n%s\n", all_ok ? "Tous les vecteurs de test ont réussi." : "ECHEC : au moins un vecteur de test est faux.");
    return all_ok ? 0 : 1;
}

// Test vectors main function
#ifdef ASCON_ORIGINAL_MAIN
int main() {
    return run_tests();
}
#endif 