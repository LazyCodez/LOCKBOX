#include "../totp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_rfc6238_vectors(void) {
    static const uint64_t timestamps[] = {
        59ULL, 1111111109ULL, 1111111111ULL,
        1234567890ULL, 2000000000ULL, 20000000000ULL,
    };
    static const char* expected[] = {
        "287082", "081152", "050471", "005924", "279037", "353130",
    };
    static const uint8_t secret[] = "12345678901234567890";
    char code[7];

    for(size_t i = 0; i < sizeof(timestamps) / sizeof(timestamps[0]); i++) {
        assert(lockbox_totp_generate(secret, sizeof(secret) - 1, timestamps[i], code));
        assert(strcmp(code, expected[i]) == 0);
    }
}

static void test_base32_vectors(void) {
    uint8_t decoded[16];
    size_t length = 0;

    assert(lockbox_base32_decode("MY======", decoded, sizeof(decoded), &length));
    assert(length == 1 && decoded[0] == 'f');

    assert(lockbox_base32_decode("MZXQ====", decoded, sizeof(decoded), &length));
    assert(length == 2 && memcmp(decoded, "fo", 2) == 0);

    assert(lockbox_base32_decode("MZXW6", decoded, sizeof(decoded), &length));
    assert(length == 3 && memcmp(decoded, "foo", 3) == 0);

    assert(!lockbox_base32_decode("MZ======", decoded, sizeof(decoded), &length));
    assert(length == 0);

    assert(!lockbox_base32_decode("MZXW7", decoded, sizeof(decoded), &length));
    assert(length == 0);

    assert(!lockbox_base32_decode("MZXW6====", decoded, sizeof(decoded), &length));
    assert(length == 0);
}

int main(void) {
    test_rfc6238_vectors();
    test_base32_vectors();
    puts("TOTP/Base32 tests passed");
    return 0;
}
