#ifndef HIDHOP_CORE_H
#define HIDHOP_CORE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* ABI 1. All buffers belong to the caller; no pointer is retained or freed.
 * Errors are negative: 1 unsupported command, 2 invalid argument,
 * 3 insufficient output capacity, 4 malformed frame. No output on error.
 * All pointers must cover their declared lengths; null input is allowed only
 * with zero length. HhResponse output must be properly aligned. */
enum { HH_MAX_PACKET = 128, HH_MAX_NAME = 20 };
typedef struct {
    uint32_t command;
    uint32_t values[5];
    uint32_t text_len;
    uint8_t text[64];
} HhResponse;
uint32_t hh_abi_version(void);
int32_t hh_encode(uint8_t command, int64_t a, int64_t b, int64_t c,
                  const uint8_t *data, size_t data_len, uint8_t *out, size_t out_capacity);
int32_t hh_decode(const uint8_t *data, size_t data_len, HhResponse *out);
#ifdef __cplusplus
}
#endif
#endif
