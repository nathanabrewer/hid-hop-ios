#include "hidhop_core.h"
#include <assert.h>
#include <string.h>
_Static_assert(sizeof(HhResponse) == 48, "ABI layout changed");
_Static_assert(offsetof(HhResponse, text) == 28, "ABI layout changed");
int main(void) {
    assert(hh_abi_version() == 1);
    uint8_t out[128]; memset(out, 0xcc, sizeof(out));
    assert(hh_encode(1, -32768, 32767, 0, NULL, 0, out, 5) == -3);
    assert(out[0] == 0xcc);
    assert(hh_encode(1, -32768, 32767, 0, NULL, 0, out, sizeof(out)) == 6);
    const uint8_t want[] = {1, 4, 0, 128, 255, 127};
    assert(memcmp(out, want, sizeof(want)) == 0);
    assert(hh_encode(0x20, 0, 0, 0, NULL, 1, out, sizeof(out)) == -2);
    assert(hh_encode(0x42, 0, 0, 0, NULL, 0, NULL, 0) == -3);
    memcpy(out, "hello", 5);
    assert(hh_encode(0x20, 0, 0, 0, out, 5, out, sizeof(out)) == 9);
    assert(memcmp(out + 4, "hello", 5) == 0);
    HhResponse r = {0};
    const uint8_t info[] = {0x43, 8, 1, 0, 1, 0, 255, 255, 255, 255};
    assert(hh_decode(info, sizeof(info), &r) == 0);
    assert(r.command == 0x43 && r.values[4] == UINT32_MAX);
    assert(hh_decode(info, sizeof(info) - 1, &r) == -4);
    assert(r.values[4] == UINT32_MAX);
    assert(hh_decode(NULL, 0, &r) == -4);
    assert(hh_decode(info, sizeof(info), NULL) == -4);
    return 0;
}
