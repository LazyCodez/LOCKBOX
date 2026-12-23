#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LOCKBOX_KEY_SIZE 32
#define LOCKBOX_SALT_SIZE 16
#define LOCKBOX_NONCE_SIZE 12
#define LOCKBOX_TAG_SIZE 16

/* PBKDF2-HMAC-SHA256. Passwords and derived keys must be cleared by the caller. */
bool lockbox_derive_key(
    const char* password,
    size_t password_length,
    const uint8_t salt[LOCKBOX_SALT_SIZE],
    uint8_t key[LOCKBOX_KEY_SIZE]);

/* AES-256-GCM authenticated encryption using the Flipper HAL. */
bool lockbox_encrypt(
    const uint8_t key[LOCKBOX_KEY_SIZE],
    const uint8_t nonce[LOCKBOX_NONCE_SIZE],
    const uint8_t* plaintext,
    uint8_t* ciphertext,
    size_t length,
    uint8_t tag[LOCKBOX_TAG_SIZE]);

bool lockbox_decrypt(
    const uint8_t key[LOCKBOX_KEY_SIZE],
    const uint8_t nonce[LOCKBOX_NONCE_SIZE],
    const uint8_t* ciphertext,
    uint8_t* plaintext,
    size_t length,
    const uint8_t tag[LOCKBOX_TAG_SIZE]);

void lockbox_random(uint8_t* output, size_t length);
