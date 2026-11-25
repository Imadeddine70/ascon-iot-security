/* Prints "ad_len pt_len hex(ciphertext||tag)" for every combination of lengths 0..24,
 * using the same deterministic inputs as tests/ascon_ref.py (pattern_inputs).
 * Also checks that decryption returns the plaintext and rejects a modified tag. */
#include <stdio.h>
#include <string.h>
#include "../AsconOriginal.h"

int main(void)
{
    uint8_t key[16], nonce[16];
    for (int i = 0; i < 16; i++) { key[i] = (uint8_t)(i * 7 + 1); nonce[i] = (uint8_t)(i * 5 + 3); }
    int failures = 0;
    for (size_t ad_len = 0; ad_len <= 24; ad_len++) {
        for (size_t pt_len = 0; pt_len <= 24; pt_len++) {
            uint8_t ad[32], pt[32], out[64], back[32];
            for (size_t i = 0; i < 32; i++) {
                ad[i] = (uint8_t)(i * 3 + ad_len);
                pt[i] = (uint8_t)(i * 11 + pt_len);
            }
            int n = ascon_encrypt(key, nonce, ad_len ? ad : NULL, ad_len, pt_len ? pt : NULL, pt_len, out);
            printf("%zu %zu ", ad_len, pt_len);
            for (int i = 0; i < n; i++) printf("%02x", out[i]);
            printf("\n");

            int m = ascon_decrypt(key, nonce, ad_len ? ad : NULL, ad_len, out, (size_t)n, back);
            if (m != (int)pt_len || memcmp(back, pt, pt_len) != 0) {
                fprintf(stderr, "decrypt failed ad_len=%zu pt_len=%zu\n", ad_len, pt_len);
                failures++;
            }
            out[n - 1] ^= 1;
            if (ascon_decrypt(key, nonce, ad_len ? ad : NULL, ad_len, out, (size_t)n, back) != -1) {
                fprintf(stderr, "modified tag accepted ad_len=%zu pt_len=%zu\n", ad_len, pt_len);
                failures++;
            }
        }
    }
    return failures ? 1 : 0;
}
