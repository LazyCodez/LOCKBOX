#pragma once

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LockboxBleServiceHid LockboxBleServiceHid;

LockboxBleServiceHid* lockbox_hid_service_start(void);

void lockbox_hid_service_stop(LockboxBleServiceHid* service);

bool lockbox_hid_service_update_report_map(LockboxBleServiceHid* service, const uint8_t* data, uint16_t len);

bool lockbox_hid_service_update_input_report(
    LockboxBleServiceHid* service,
    uint8_t input_report_num,
    uint8_t* data,
    uint16_t len);

// Expects data to be of length BLE_SVC_HID_INFO_LEN (4 bytes)
bool lockbox_hid_service_update_info(LockboxBleServiceHid* service, uint8_t* data);

#ifdef __cplusplus
}
#endif