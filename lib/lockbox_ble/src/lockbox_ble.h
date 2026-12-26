#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct LockboxBleKeyboard LockboxBleKeyboard;
typedef uint16_t (*LockboxBleKeyMapper)(char value);

LockboxBleKeyboard* lockbox_ble_keyboard_start(void);
void lockbox_ble_keyboard_stop(LockboxBleKeyboard* keyboard);
bool lockbox_ble_keyboard_is_connected(LockboxBleKeyboard* keyboard);
bool lockbox_ble_keyboard_type(
    LockboxBleKeyboard* keyboard,
    const char* value,
    LockboxBleKeyMapper mapper);
