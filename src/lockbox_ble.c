#include "lockbox_ble.h"

#include <furi.h>
#include <furi_hal_version.h>
#include <bt/bt_service/bt.h>
#include <extra_profiles/hid_profile.h>

#include <stdlib.h>
#include <string.h>

struct LockboxBleKeyboard {
    Bt* bt;
    FuriHalBleProfileBase* profile;
    volatile bool connected;
};

static void lockbox_ble_status_changed(BtStatus status, void* context) {
    LockboxBleKeyboard* keyboard = context;
    if(keyboard) {
        keyboard->connected = (status == BtStatusConnected);
    }
}

LockboxBleKeyboard* lockbox_ble_keyboard_start(void) {
    LockboxBleKeyboard* keyboard = calloc(1, sizeof(LockboxBleKeyboard));
    if(!keyboard) return NULL;

    keyboard->bt = furi_record_open(RECORD_BT);
    bt_keys_storage_set_storage_path(keyboard->bt, "/ext/apps_data/lockbox/.bt_hid.keys");

    /*
     * Use Unleashed's native HID profile. It supplies the complete HID-over-GATT
     * service set (keyboard, mouse and consumer reports), descriptors, report
     * map, battery and device-information services expected by Windows.
     */
    keyboard->profile = bt_profile_start(keyboard->bt, ble_profile_hid, NULL);
    if(!keyboard->profile) {
        bt_keys_storage_set_default_path(keyboard->bt);
        furi_record_close(RECORD_BT);
        free(keyboard);
        return NULL;
    }

    bt_set_status_changed_callback(keyboard->bt, lockbox_ble_status_changed, keyboard);
    return keyboard;
}

void lockbox_ble_keyboard_stop(LockboxBleKeyboard* keyboard) {
    if(!keyboard) return;

    if(keyboard->bt) {
        bt_set_status_changed_callback(keyboard->bt, NULL, NULL);
        if(keyboard->profile) {
            ble_profile_hid_kb_release_all(keyboard->profile);
        }
        bt_disconnect(keyboard->bt);
        furi_delay_ms(200);
        bt_keys_storage_set_default_path(keyboard->bt);
        bt_profile_restore_default(keyboard->bt);
        furi_record_close(RECORD_BT);
    }

    memset(keyboard, 0, sizeof(*keyboard));
    free(keyboard);
}

bool lockbox_ble_keyboard_is_connected(LockboxBleKeyboard* keyboard) {
    return keyboard && keyboard->connected;
}

bool lockbox_ble_keyboard_type(
    LockboxBleKeyboard* keyboard,
    const char* value,
    LockboxBleKeyMapper mapper) {
    if(!keyboard || !keyboard->profile || !keyboard->connected || !value || !mapper) {
        return false;
    }

    bool typed = true;
    for(const char* p = value; *p; p++) {
        uint16_t key = mapper(*p);
        if((key & 0xFF) == 0) {
            typed = false;
            continue;
        }

        if(!ble_profile_hid_kb_press(keyboard->profile, key)) {
            typed = false;
            break;
        }
        furi_delay_ms(25);

        if(!ble_profile_hid_kb_release(keyboard->profile, key)) {
            typed = false;
            break;
        }
        furi_delay_ms(25);
    }

    ble_profile_hid_kb_release_all(keyboard->profile);
    return typed;
}
