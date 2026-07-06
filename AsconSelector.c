#include "AsconSelector.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Threshold constants for decision making
#define BATTERY_LOW_THRESHOLD    20.0f  // 20% battery is considered low
#define BATTERY_MEDIUM_THRESHOLD 50.0f  // 50% battery is considered medium
#define RAM_LOW_THRESHOLD        64     // 64KB RAM is considered low
#define RAM_MEDIUM_THRESHOLD     256    // 256KB RAM is considered medium
#define CRITICALITY_HIGH         8      // 8+ out of 10 is considered high criticality
#define CRITICALITY_MEDIUM       5      // 5+ out of 10 is considered medium criticality
#define MESSAGE_SIZE_SMALL       32     // 32 bytes or less is a small message
#define MESSAGE_SIZE_MEDIUM      128    // 128 bytes or less is a medium message

// Decision model weights
#define WEIGHT_BATTERY       0.30f  // 30% weight to battery
#define WEIGHT_RAM           0.20f  // 20% weight to RAM
#define WEIGHT_CRITICALITY   0.35f  // 35% weight to data criticality
#define WEIGHT_REALTIME      0.10f  // 10% weight to real-time requirement
#define WEIGHT_MESSAGE_SIZE  0.05f  // 5% weight to message size

// Calculate battery score (0-1)
static float get_battery_score(float battery_percentage) {
    if (battery_percentage <= BATTERY_LOW_THRESHOLD) {
        return 0.0f;  // Very constrained
    } else if (battery_percentage <= BATTERY_MEDIUM_THRESHOLD) {
        return 0.5f;  // Moderately constrained
    } else {
        return 1.0f;  // Not constrained
    }
}

// Calculate RAM score (0-1)
static float get_ram_score(uint32_t available_ram_kb) {
    if (available_ram_kb <= RAM_LOW_THRESHOLD) {
        return 0.0f;  // Very constrained
    } else if (available_ram_kb <= RAM_MEDIUM_THRESHOLD) {
        return 0.5f;  // Moderately constrained
    } else {
        return 1.0f;  // Not constrained
    }
}

// Calculate criticality score (0-1)
static float get_criticality_score(uint8_t data_criticality) {
    if (data_criticality >= CRITICALITY_HIGH) {
        return 1.0f;  // High criticality needs more security
    } else if (data_criticality >= CRITICALITY_MEDIUM) {
        return 0.5f;  // Medium criticality
    } else {
        return 0.0f;  // Low criticality can use lighter security
    }
}

// Calculate message size score (0-1)
static float get_message_size_score(uint32_t message_size_bytes) {
    if (message_size_bytes <= MESSAGE_SIZE_SMALL) {
        return 0.0f;  // Small messages favor lightweight
    } else if (message_size_bytes <= MESSAGE_SIZE_MEDIUM) {
        return 0.5f;  // Medium messages
    } else {
        return 1.0f;  // Large messages favor standard implementation
    }
}

// Calculate real-time score (0-1)
static float get_realtime_score(bool realtime_required) {
    return realtime_required ? 0.0f : 1.0f;  // Real-time favors lightweight
}

// Main selection function
AsconSelection select_ascon_implementation(const IoTContext* context) {
    AsconSelection selection;
    
    // Initialize scores
    float battery_score = get_battery_score(context->battery_percentage);
    float ram_score = get_ram_score(context->available_ram_kb);
    float criticality_score = get_criticality_score(context->data_criticality);
    float realtime_score = get_realtime_score(context->realtime_required);
    float message_size_score = get_message_size_score(context->message_size_bytes);
    
    // Calculate weighted composite score (0-1)
    float composite_score = 
        (battery_score * WEIGHT_BATTERY) +
        (ram_score * WEIGHT_RAM) +
        (criticality_score * WEIGHT_CRITICALITY) +
        (realtime_score * WEIGHT_REALTIME) +
        (message_size_score * WEIGHT_MESSAGE_SIZE);
    
    // Decide implementation based on score
     if (composite_score >= 0.75f) {
        selection.selected_implementation = ASCON_SHORT_STANDARD;
        selection.security_score = 9;
        selection.performance_score = 7;
        selection.energy_efficiency = 6;
    } else if (composite_score >= 0.4f) {
        selection.selected_implementation = ASCON_SHORT_BALANCED;
        selection.security_score = 8;
        selection.performance_score = 8;
        selection.energy_efficiency = 8;
    } else {
        selection.selected_implementation = ASCON_SHORT_ULTRASHORT;
        selection.security_score = 7;
        selection.performance_score = 10;
        selection.energy_efficiency = 10;
    }
    selection.use_masking = (context->data_criticality >= CRITICALITY_HIGH);
    return selection;
}

int encrypt_with_selection(
    const AsconSelection* selection,
    const uint8_t* key,
    const uint8_t* nonce,
    const uint8_t* ad, size_t ad_len,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* ciphertext
) {
    const char* mode;
    switch (selection->selected_implementation) {
        case ASCON_SHORT_STANDARD:   mode = "standard"; break;
        case ASCON_SHORT_BALANCED:   mode = "balanced"; break;
        case ASCON_SHORT_ULTRASHORT: mode = "ultra-short"; break;
        default:                     mode = "balanced"; // Fallback
    }

    AsconShortComplete ctx;
    ascon_short_init(&ctx, key, nonce, ad, ad_len, mode, selection->use_masking);
    int result = ascon_short_encrypt(&ctx, plaintext, pt_len, ciphertext);
    ascon_short_free(&ctx);
    return result;
}

int decrypt_with_selection(
    const AsconSelection* selection,
    const uint8_t* key,
    const uint8_t* nonce,
    const uint8_t* ad, size_t ad_len,
    const uint8_t* ct_tag, size_t ct_tag_len,
    uint8_t* plaintext
) {
    const char* mode;
    switch (selection->selected_implementation) {
        case ASCON_SHORT_STANDARD:   mode = "standard"; break;
        case ASCON_SHORT_BALANCED:   mode = "balanced"; break;
        case ASCON_SHORT_ULTRASHORT: mode = "ultra-short"; break;
        default:                     mode = "balanced";
    }
    AsconShortComplete ctx;
    ascon_short_init(&ctx, key, nonce, ad, ad_len, mode, selection->use_masking);
    int result = ascon_short_decrypt(&ctx, ct_tag, ct_tag_len, 0, plaintext);
    ascon_short_free(&ctx);
    return result;
}

// Print selection information
void print_selection_info(const AsconSelection* selection) {
    printf("Ascon Selection Decision:\n");
    printf("-------------------------\n");
    
    // Print selected implementation
    printf("Selected Implementation: ");
    switch (selection->selected_implementation) {
        case ASCON_ORIGINAL:
            printf("Ascon Original (Full Implementation)\n");
            break;
        case ASCON_SHORT_STANDARD:
            printf("Ascon Short - Standard Mode (12/6/12 rounds)\n");
            break;
        case ASCON_SHORT_BALANCED:
            printf("Ascon Short - Balanced Mode (10/5/10 rounds)\n");
            break;
        case ASCON_SHORT_ULTRASHORT:
            printf("Ascon Short - Ultra-Short Mode (8/4/8 rounds)\n");
            break;
        default:
            printf("Unknown\n");
    }
    
    // Print security features
    printf("Side-Channel Masking: %s\n", selection->use_masking ? "Enabled" : "Disabled");
    
    // Print scores
    printf("Security Score: %d/10\n", selection->security_score);
    printf("Performance Score: %d/10\n", selection->performance_score);
    printf("Energy Efficiency: %d/10\n", selection->energy_efficiency);
    
    printf("-------------------------\n");
} 
#ifdef ASCON_SELECTOR_MAIN
int main() {
    printf("Selector logic test\n");
    // ... tu peux mettre du test ici ...
    return 0;
}
#endif