#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Decode an RFC 4648 Base32 secret into raw key bytes. */
bool lockbox_base32_decode(const char* input, uint8_t* output, size_t output_capacity, size_t* output_length);

/* Generate an RFC 6238 TOTP code (SHA-1, 6 digits, 30-second period). */
bool lockbox_totp_generate(const uint8_t* key, size_t key_length, uint64_t unix_time, char output[7]);

/* Run built-in Base32 and RFC 6238 SHA-1 known-answer tests. */
bool lockbox_totp_self_test(void);
