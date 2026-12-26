#include "lockbox_ble.h"

#include <furi.h>
#include <furi_hal_version.h>
#include <furi_hal_bt.h>
#include <bt/bt_service/bt.h>
#include <furi_ble/profile_interface.h>
#include "lockbox_hid_service.h"
#include <furi_ble/gatt.h>

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define LOCKBOX_HID_REPORT_LEN 8
#define HID_SERVICE_UUID 0x1812
#define HID_APPEARANCE_KEYBOARD 0x03C1

typedef struct {
    FuriHalBleProfileBase base;
    LockboxBleServiceHid* hid;
    uint8_t keyboard_report[LOCKBOX_HID_REPORT_LEN];
} LockboxBleProfile;

struct LockboxBleKeyboard {
    Bt* bt;
    FuriHalBleProfileBase* profile;
    volatile bool connected;
};

/* Full keyboard + mouse + consumer report map, matching Unleashed's HID profile. */
static const uint8_t lockbox_report_map[] = {
    /* Keyboard, report ID 1 */
    0x05,0x01,0x09,0x06,0xA1,0x01,0x85,0x01,0x05,0x07,
    0x19,0xE0,0x29,0xE7,0x15,0x00,0x25,0x01,0x75,0x01,
    0x95,0x08,0x81,0x02,0x95,0x01,0x75,0x08,0x81,0x01,
    0x05,0x08,0x95,0x08,0x75,0x01,0x19,0x01,0x29,0x08,
    0x91,0x02,0x95,0x06,0x75,0x08,0x15,0x00,0x26,0xFF,0x00,
    0x05,0x07,0x19,0x00,0x2A,0xFF,0x00,0x81,0x00,0xC0,
    /* Mouse, report ID 2 */
    0x05,0x01,0x09,0x02,0xA1,0x01,0x09,0x01,0xA1,0x00,
    0x85,0x02,0x05,0x09,0x19,0x01,0x29,0x03,0x15,0x00,
    0x25,0x01,0x95,0x03,0x75,0x01,0x81,0x02,0x95,0x05,
    0x75,0x01,0x81,0x01,0x05,0x01,0x09,0x30,0x09,0x31,
    0x09,0x38,0x15,0x81,0x25,0x7F,0x75,0x08,0x95,0x03,
    0x81,0x06,0xC0,0xC0,
    /* Consumer control, report ID 3 */
    0x05,0x0C,0x09,0x01,0xA1,0x01,0x85,0x03,0x15,0x00,
    0x26,0xFF,0x03,0x19,0x00,0x2A,0xFF,0x03,0x95,0x01,
    0x75,0x10,0x81,0x00,0xC0,
};

static FuriHalBleProfileTemplate lockbox_profile_template;

static FuriHalBleProfileBase* lockbox_profile_start(FuriHalBleProfileParams params) {
    UNUSED(params);
    LockboxBleProfile* profile = calloc(1, sizeof(LockboxBleProfile));
    if(!profile) return NULL;

    profile->base.config = &lockbox_profile_template;
    profile->hid = lockbox_hid_service_start();
    if(!profile->hid) {
        free(profile);
        return NULL;
    }

    if(!lockbox_hid_service_update_report_map(
           profile->hid, lockbox_report_map, sizeof(lockbox_report_map))) {
        lockbox_hid_service_stop(profile->hid);
        free(profile);
        return NULL;
    }

    uint8_t info[4] = {0x01, 0x01, 0x00, 0x03};
    lockbox_hid_service_update_info(profile->hid, info);
    return &profile->base;
}

static void lockbox_profile_stop(FuriHalBleProfileBase* base) {
    if(!base) return;
    LockboxBleProfile* profile = (LockboxBleProfile*)base;
    if(profile->hid) lockbox_hid_service_stop(profile->hid);
    free(profile);
}

static void lockbox_profile_get_gap_config(
    GapConfig* config,
    FuriHalBleProfileParams params) {
    UNUSED(params);
    furi_check(config);
    memset(config, 0, sizeof(GapConfig));
    config->adv_service.UUID_Type = UUID_TYPE_16;
    config->adv_service.Service_UUID_16 = HID_SERVICE_UUID;
    config->appearance_char = HID_APPEARANCE_KEYBOARD;
    config->bonding_mode = true;
    config->pairing_method = GapPairingPinCodeVerifyYesNo;
    config->conn_param.conn_int_min = 0x0006;
    config->conn_param.conn_int_max = 0x0024;
    config->conn_param.slave_latency = 0;
    config->conn_param.supervisor_timeout = 0;
    memcpy(config->mac_address, furi_hal_version_get_ble_mac(), sizeof(config->mac_address));
    config->mac_address[2]++;
    snprintf(config->adv_name, sizeof(config->adv_name), "%cLOCKBOX %s",
        furi_hal_version_get_ble_local_device_name_ptr()[0],
        furi_hal_version_get_name_ptr());
}

static FuriHalBleProfileTemplate lockbox_profile_template = {
    .start = lockbox_profile_start,
    .stop = lockbox_profile_stop,
    .get_gap_config = lockbox_profile_get_gap_config,
};

static void lockbox_ble_status_changed(BtStatus status, void* context) {
    LockboxBleKeyboard* keyboard = context;
    if(keyboard) keyboard->connected = (status == BtStatusConnected);
}

LockboxBleKeyboard* lockbox_ble_keyboard_start(void) {
    LockboxBleKeyboard* keyboard = calloc(1, sizeof(LockboxBleKeyboard));
    if(!keyboard) return NULL;

    keyboard->bt = furi_record_open(RECORD_BT);
    bt_keys_storage_set_storage_path(keyboard->bt, "/ext/apps_data/lockbox/.bt_hid.keys");

    /* Register before profile startup so an early connection-state transition
       cannot be missed while the HID profile is being installed. */
    bt_set_status_changed_callback(keyboard->bt, lockbox_ble_status_changed, keyboard);
    keyboard->profile = bt_profile_start(keyboard->bt, &lockbox_profile_template, NULL);
    if(!keyboard->profile) {
        bt_set_status_changed_callback(keyboard->bt, NULL, NULL);
        bt_keys_storage_set_default_path(keyboard->bt);
        furi_record_close(RECORD_BT);
        free(keyboard);
        return NULL;
    }
    return keyboard;
}

void lockbox_ble_keyboard_stop(LockboxBleKeyboard* keyboard) {
    if(!keyboard) return;
    if(keyboard->bt) {
        bt_set_status_changed_callback(keyboard->bt, NULL, NULL);
        if(keyboard->profile) {
            LockboxBleProfile* profile = (LockboxBleProfile*)keyboard->profile;
            memset(profile->keyboard_report, 0, sizeof(profile->keyboard_report));
            lockbox_hid_service_update_input_report(
                profile->hid, 0, profile->keyboard_report, sizeof(profile->keyboard_report));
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

    LockboxBleProfile* profile = (LockboxBleProfile*)keyboard->profile;
    bool typed = true;
    for(const char* p = value; *p; p++) {
        uint16_t mapped = mapper(*p);
        uint8_t usage = mapped & 0xFF;
        if(!usage) {
            typed = false;
            continue;
        }

        memset(profile->keyboard_report, 0, sizeof(profile->keyboard_report));
        profile->keyboard_report[0] = mapped >> 8;
        profile->keyboard_report[2] = usage;
        if(!lockbox_hid_service_update_input_report(
               profile->hid, 0, profile->keyboard_report, sizeof(profile->keyboard_report))) {
            typed = false;
            break;
        }
        furi_delay_ms(25);

        memset(profile->keyboard_report, 0, sizeof(profile->keyboard_report));
        if(!lockbox_hid_service_update_input_report(
               profile->hid, 0, profile->keyboard_report, sizeof(profile->keyboard_report))) {
            typed = false;
            break;
        }
        furi_delay_ms(25);
    }

    memset(profile->keyboard_report, 0, sizeof(profile->keyboard_report));
    lockbox_hid_service_update_input_report(
        profile->hid, 0, profile->keyboard_report, sizeof(profile->keyboard_report));
    return typed;
}
