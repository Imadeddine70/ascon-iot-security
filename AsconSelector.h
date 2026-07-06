#ifndef ASCON_SELECTOR_H
#define ASCON_SELECTOR_H

#include <stdint.h>
#include <stdbool.h>
#include "AsconOriginal.h"
#include "AsconShort.h"

// IoT node resource context
typedef struct {
    float battery_percentage;    // 0-100%
    uint32_t available_ram_kb;   // Available RAM in KB
    uint8_t data_criticality;    // 0-10, where 10 is most critical
    bool realtime_required;      // Whether real-time processing is needed
    uint32_t message_size_bytes; // Size of the message to process
} IoTContext;

// Ascon selection result
typedef struct {
    enum {
        ASCON_ORIGINAL,
        ASCON_SHORT_STANDARD,
        ASCON_SHORT_BALANCED,
        ASCON_SHORT_ULTRASHORT
    } selected_implementation;
    
    bool use_masking;            // Whether to use side-channel masking
    uint8_t security_score;      // 1-10, estimated security level
    uint8_t performance_score;   // 1-10, estimated performance level
    uint8_t energy_efficiency;   // 1-10, estimated energy efficiency
} AsconSelection;

// Main function to select appropriate Ascon implementation
AsconSelection select_ascon_implementation(const IoTContext* context);

// Utility to encrypt using the selected implementation
int encrypt_with_selection(
    const AsconSelection* selection,
    const uint8_t* key,
    const uint8_t* nonce,
    const uint8_t* ad, size_t ad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext
);

// Utility to decrypt using the selected implementation
int decrypt_with_selection(
    const AsconSelection* selection,
    const uint8_t* key,
    const uint8_t* nonce,
    const uint8_t* ad, size_t ad_len,
    const uint8_t* ct_tag, size_t ct_tag_len,
    uint8_t* plaintext
);

// Function to print a human-readable description of the selection
void print_selection_info(const AsconSelection* selection);

#endif // ASCON_SELECTOR_H 