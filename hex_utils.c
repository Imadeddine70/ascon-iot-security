#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Convert a hex string to a byte array
void hex_to_bytes(const char* hex, uint8_t* bytes) {
    size_t len = strlen(hex);
    for (size_t i = 0; i < len; i += 2) {
        char byte_str[3] = {hex[i], hex[i+1], '\0'};
        bytes[i/2] = (uint8_t)strtol(byte_str, NULL, 16);
    }
} 