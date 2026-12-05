#ifndef HIDHOP_AUTHENTICATOR_H
#define HIDHOP_AUTHENTICATOR_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
/* Internal-only helper. Output goes directly to private slot storage, never BLE. */
bool hh_fido_generate_master(const uint8_t random[32], const uint8_t *contribution,
    size_t contribution_len, uint8_t slot, uint8_t output[32]);
/* Internal USB authenticator entry point. Never exposed to BLE/JSONL/mesh. */
size_t hh_fido_ctap(const uint8_t *roots, uint8_t occupied, uint8_t active,
    const uint8_t *input, size_t len, const uint8_t nonce[32], bool physical_touch,
    uint8_t *output, size_t capacity);
#endif
