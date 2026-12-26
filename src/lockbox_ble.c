#include "lockbox_ble.h"

#include <furi.h>
#include <furi_hal_bt.h>
#include <furi_hal_version.h>
#include <bt/bt_service/bt.h>
#include <furi_ble/profile_interface.h>
#include <furi_ble/gatt.h>

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Bluetooth SIG HID/GATT identifiers and ATT properties used by the keyboard profile. */
#define HUMAN_INTERFACE_DEVICE_SERVICE_UUID 0x1812
#define PROTOCOL_MODE_CHAR_UUID 0x2A4E
#define REPORT_MAP_CHAR_UUID 0x2A4B
#define HID_INFORMATION_CHAR_UUID 0x2A4A
#define HID_CONTROL_POINT_CHAR_UUID 0x2A4C
#define REPORT_CHAR_UUID 0x2A4D
#define REPORT_REFERENCE_DESCRIPTOR_UUID 0x2908
#define GAP_APPEARANCE_KEYBOARD 0x03C1
#define ATTR_ACCESS_READ 0x01
#define CHAR_VALUE_LEN_CONSTANT 0x00

#define LOCKBOX_HID_REPORT_LENGTH 8
#define LOCKBOX_HID_ATTRIBUTE_COUNT 13

typedef struct {
    FuriHalBleProfileBase base;
    uint16_t service_handle;
    BleGattCharacteristicInstance protocol_mode;
    BleGattCharacteristicInstance report_map;
    BleGattCharacteristicInstance information;
    BleGattCharacteristicInstance control_point;
    BleGattCharacteristicInstance input_report;
    uint8_t report[LOCKBOX_HID_REPORT_LENGTH];
} LockboxBleProfile;

struct LockboxBleKeyboard {
    Bt* bt;
    FuriHalBleProfileBase* profile;
    volatile bool connected;
};

static const Service_UUID_t lockbox_hid_service_uuid = {
    .Service_UUID_16 = HUMAN_INTERFACE_DEVICE_SERVICE_UUID,
};

static const uint8_t lockbox_report_map[] = {
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x06,       /* Usage (Keyboard) */
    0xA1, 0x01,       /* Collection (Application) */
    0x85, 0x01,       /* Report ID (1) */
    0x05, 0x07,       /* Usage Page (Keyboard/Keypad) */
    0x19, 0xE0,       /* Usage Minimum (Left Control) */
    0x29, 0xE7,       /* Usage Maximum (Right GUI) */
    0x15, 0x00,       /* Logical Minimum (0) */
    0x25, 0x01,       /* Logical Maximum (1) */
    0x75, 0x01,       /* Report Size (1) */
    0x95, 0x08,       /* Report Count (8) */
    0x81, 0x02,       /* Input (Data, Variable, Absolute) */
    0x95, 0x01,       /* Report Count (1) */
    0x75, 0x08,       /* Report Size (8) */
    0x81, 0x01,       /* Input (Constant) */
    0x95, 0x06,       /* Report Count (6) */
    0x75, 0x08,       /* Report Size (8) */
    0x15, 0x00,       /* Logical Minimum (0) */
    0x25, 0x65,       /* Logical Maximum (101) */
    0x05, 0x07,       /* Usage Page (Keyboard/Keypad) */
    0x19, 0x00,       /* Usage Minimum (0) */
    0x29, 0x65,       /* Usage Maximum (101) */
    0x81, 0x00,       /* Input (Data, Array) */
    0xC0              /* End Collection */
};

static const uint8_t lockbox_hid_information[4] = {0x01, 0x01, 0x00, 0x03};
static const uint8_t lockbox_zero_report[LOCKBOX_HID_REPORT_LENGTH] = {0};
static const uint8_t lockbox_report_reference[2] = {0x01, 0x01};
static const uint8_t lockbox_protocol_mode_value = 0x01;
static const uint8_t lockbox_control_point_value = 0x00;

static bool lockbox_report_reference_callback(
    const void* context,
    const uint8_t** data,
    uint16_t* data_len) {
    UNUSED(context);
    *data_len = sizeof(lockbox_report_reference);
    if(data) *data = lockbox_report_reference;
    return false;
}

static BleGattCharacteristicDescriptorParams lockbox_report_reference_descriptor = {
    .uuid.Char_UUID_16 = REPORT_REFERENCE_DESCRIPTOR_UUID,
    .data_callback.fn = lockbox_report_reference_callback,
    .data_callback.context = NULL,
    .uuid_type = UUID_TYPE_16,
    .max_length = sizeof(lockbox_report_reference),
    .security_permissions = ATTR_PERMISSION_NONE,
    .access_permissions = ATTR_ACCESS_READ_WRITE,
    .gatt_evt_mask = GATT_DONT_NOTIFY_EVENTS,
    .is_variable = CHAR_VALUE_LEN_CONSTANT,
};

static const BleGattCharacteristicParams lockbox_protocol_mode_characteristic = {
    .name = "Protocol Mode",
    .data_prop_type = FlipperGattCharacteristicDataFixed,
    .data.fixed.ptr = &lockbox_protocol_mode_value,
    .data.fixed.length = sizeof(lockbox_protocol_mode_value),
    .uuid.Char_UUID_16 = PROTOCOL_MODE_CHAR_UUID,
    .uuid_type = UUID_TYPE_16,
    .char_properties = CHAR_PROP_READ | CHAR_PROP_WRITE_WITHOUT_RESP,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_NOTIFY_ATTRIBUTE_WRITE,
    .is_variable = CHAR_VALUE_LEN_CONSTANT,
};

static const BleGattCharacteristicParams lockbox_report_map_characteristic = {
    .name = "Report Map",
    .data_prop_type = FlipperGattCharacteristicDataFixed,
    .data.fixed.ptr = lockbox_report_map,
    .data.fixed.length = sizeof(lockbox_report_map),
    .uuid.Char_UUID_16 = REPORT_MAP_CHAR_UUID,
    .uuid_type = UUID_TYPE_16,
    .char_properties = CHAR_PROP_READ,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_DONT_NOTIFY_EVENTS,
    .is_variable = CHAR_VALUE_LEN_CONSTANT,
};

static const BleGattCharacteristicParams lockbox_information_characteristic = {
    .name = "HID Information",
    .data_prop_type = FlipperGattCharacteristicDataFixed,
    .data.fixed.ptr = lockbox_hid_information,
    .data.fixed.length = sizeof(lockbox_hid_information),
    .uuid.Char_UUID_16 = HID_INFORMATION_CHAR_UUID,
    .uuid_type = UUID_TYPE_16,
    .char_properties = CHAR_PROP_READ,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_DONT_NOTIFY_EVENTS,
    .is_variable = CHAR_VALUE_LEN_CONSTANT,
};

static const BleGattCharacteristicParams lockbox_control_point_characteristic = {
    .name = "HID Control Point",
    .data_prop_type = FlipperGattCharacteristicDataFixed,
    .data.fixed.ptr = &lockbox_control_point_value,
    .data.fixed.length = sizeof(lockbox_control_point_value),
    .uuid.Char_UUID_16 = HID_CONTROL_POINT_CHAR_UUID,
    .uuid_type = UUID_TYPE_16,
    .char_properties = CHAR_PROP_WRITE_WITHOUT_RESP,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_NOTIFY_ATTRIBUTE_WRITE,
    .is_variable = CHAR_VALUE_LEN_CONSTANT,
};

static const BleGattCharacteristicParams lockbox_input_report_characteristic = {
    .name = "Keyboard Input Report",
    .descriptor_params = &lockbox_report_reference_descriptor,
    .data_prop_type = FlipperGattCharacteristicDataFixed,
    .data.fixed.ptr = lockbox_zero_report,
    .data.fixed.length = LOCKBOX_HID_REPORT_LENGTH,
    .uuid.Char_UUID_16 = REPORT_CHAR_UUID,
    .uuid_type = UUID_TYPE_16,
    .char_properties = CHAR_PROP_READ | CHAR_PROP_NOTIFY,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_DONT_NOTIFY_EVENTS,
    .is_variable = CHAR_VALUE_LEN_CONSTANT,
};

static void lockbox_ble_profile_get_gap_config(
    GapConfig* config,
    FuriHalBleProfileParams profile_params) {
    UNUSED(profile_params);
    furi_check(config);

    memset(config, 0, sizeof(GapConfig));
    config->adv_service.UUID_Type = UUID_TYPE_16;
    config->adv_service.Service_UUID_16 = HUMAN_INTERFACE_DEVICE_SERVICE_UUID;
    config->appearance_char = GAP_APPEARANCE_KEYBOARD;
    config->bonding_mode = true;
    config->pairing_method = GapPairingPinCodeVerifyYesNo;
    config->conn_param.conn_int_min = 0x0006;
    config->conn_param.conn_int_max = 0x0024;
    config->conn_param.slave_latency = 0;
    config->conn_param.supervisor_timeout = 0;
    memcpy(config->mac_address, furi_hal_version_get_ble_mac(), sizeof(config->mac_address));
    config->mac_address[2]++;
    snprintf(
        config->adv_name,
        sizeof(config->adv_name),
        "%cLOCKBOX %s",
        furi_hal_version_get_ble_local_device_name_ptr()[0],
        furi_hal_version_get_name_ptr());
}

static const FuriHalBleProfileTemplate lockbox_ble_profile_template;

static FuriHalBleProfileBase* lockbox_ble_profile_start(FuriHalBleProfileParams profile_params) {
    UNUSED(profile_params);
    LockboxBleProfile* profile = calloc(1, sizeof(LockboxBleProfile));
    if(!profile) return NULL;

    profile->base.config = &lockbox_ble_profile_template;
    if(!ble_gatt_service_add(
           UUID_TYPE_16,
           &lockbox_hid_service_uuid,
           PRIMARY_SERVICE,
           LOCKBOX_HID_ATTRIBUTE_COUNT,
           &profile->service_handle)) {
        free(profile);
        return NULL;
    }

    ble_gatt_characteristic_init(
        profile->service_handle,
        &lockbox_protocol_mode_characteristic,
        &profile->protocol_mode);
    ble_gatt_characteristic_init(
        profile->service_handle,
        &lockbox_report_map_characteristic,
        &profile->report_map);
    ble_gatt_characteristic_init(
        profile->service_handle,
        &lockbox_information_characteristic,
        &profile->information);
    ble_gatt_characteristic_init(
        profile->service_handle,
        &lockbox_control_point_characteristic,
        &profile->control_point);
    ble_gatt_characteristic_init(
        profile->service_handle,
        &lockbox_input_report_characteristic,
        &profile->input_report);

    return &profile->base;
}

static void lockbox_ble_profile_stop(FuriHalBleProfileBase* base) {
    furi_check(base);
    LockboxBleProfile* profile = (LockboxBleProfile*)base;
    ble_gatt_characteristic_delete(profile->service_handle, &profile->protocol_mode);
    ble_gatt_characteristic_delete(profile->service_handle, &profile->report_map);
    ble_gatt_characteristic_delete(profile->service_handle, &profile->information);
    ble_gatt_characteristic_delete(profile->service_handle, &profile->control_point);
    ble_gatt_characteristic_delete(profile->service_handle, &profile->input_report);
    ble_gatt_service_delete(profile->service_handle);
    memset(profile, 0, sizeof(*profile));
    free(profile);
}

static const FuriHalBleProfileTemplate lockbox_ble_profile_template = {
    .start = lockbox_ble_profile_start,
    .stop = lockbox_ble_profile_stop,
    .get_gap_config = lockbox_ble_profile_get_gap_config,
};

static void lockbox_ble_status_changed(BtStatus status, void* context) {
    LockboxBleKeyboard* keyboard = context;
    if(!keyboard) return;

    keyboard->connected = (status == BtStatusConnected);

    /*
     * Some firmware builds leave a custom BLE profile idle after the central
     * disconnects. Keep the HID keyboard discoverable while LOCKBOX is active.
     * The callback runs on the BT service thread, the same context used by the
     * service to apply advertising settings.
     */
    if(status == BtStatusOff && keyboard->profile) {
        furi_hal_bt_start_advertising();
    }
}

LockboxBleKeyboard* lockbox_ble_keyboard_start(void) {
    LockboxBleKeyboard* keyboard = calloc(1, sizeof(LockboxBleKeyboard));
    if(!keyboard) return NULL;

    keyboard->bt = furi_record_open(RECORD_BT);
    bt_disconnect(keyboard->bt);
    furi_delay_ms(200);
    bt_keys_storage_set_storage_path(keyboard->bt, "/ext/apps_data/lockbox/.bt_hid.keys");
    keyboard->profile = bt_profile_start(keyboard->bt, &lockbox_ble_profile_template, NULL);
    if(!keyboard->profile) {
        bt_keys_storage_set_default_path(keyboard->bt);
        furi_record_close(RECORD_BT);
        free(keyboard);
        return NULL;
    }

    /* Register before advertising so the first state transition is not missed. */
    bt_set_status_changed_callback(keyboard->bt, lockbox_ble_status_changed, keyboard);
    furi_hal_bt_start_advertising();
    return keyboard;
}

void lockbox_ble_keyboard_stop(LockboxBleKeyboard* keyboard) {
    if(!keyboard) return;
    if(keyboard->bt) {
        bt_set_status_changed_callback(keyboard->bt, NULL, NULL);
        if(keyboard->profile) {
            LockboxBleProfile* profile = (LockboxBleProfile*)keyboard->profile;
            memset(profile->report, 0, sizeof(profile->report));
            ble_gatt_characteristic_update(
                profile->service_handle, &profile->input_report, profile->report);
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
    if(!keyboard || !keyboard->profile || !keyboard->connected || !value || !mapper) return false;
    LockboxBleProfile* profile = (LockboxBleProfile*)keyboard->profile;
    bool typed = true;

    for(const char* p = value; *p; p++) {
        uint16_t mapped = mapper(*p);
        uint8_t usage = mapped & 0xFF;
        uint8_t modifiers = mapped >> 8;
        if(usage == 0) {
            typed = false;
            continue;
        }

        memset(profile->report, 0, sizeof(profile->report));
        profile->report[0] = modifiers;
        profile->report[2] = usage;
        if(!ble_gatt_characteristic_update(
               profile->service_handle, &profile->input_report, profile->report)) {
            typed = false;
            break;
        }
        furi_delay_ms(18);

        memset(profile->report, 0, sizeof(profile->report));
        if(!ble_gatt_characteristic_update(
               profile->service_handle, &profile->input_report, profile->report)) {
            typed = false;
            break;
        }
        furi_delay_ms(18);
    }

    memset(profile->report, 0, sizeof(profile->report));
    ble_gatt_characteristic_update(
        profile->service_handle, &profile->input_report, profile->report);
    return typed;
}
