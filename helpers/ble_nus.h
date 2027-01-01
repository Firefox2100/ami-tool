/*
 * BLE profile providing the Nordic UART Service, which TagMo, Pixl.js and
 * AmiLoop clients use. The firmware only ships its own serial service, so this
 * one is built directly on the GATT functions the SDK exports.
 */

#pragma once

#include <furi_ble/profile_interface.h>

/* Longest value a client can write in one go */
#define BLE_NUS_RX_MAX (244U)
/* Longest reply that can be notified */
#define BLE_NUS_TX_MAX (32U)

/* Runs on the BLE thread: copy the bytes and return, no GATT calls from here */
typedef void (*BleNusRxCallback)(const uint8_t* data, uint16_t size, void* context);

/* Also runs on the BLE thread */
typedef void (*BleNusLinkCallback)(bool connected, void* context);

extern const FuriHalBleProfileTemplate* const ble_profile_nus;

void ble_profile_nus_set_rx_callback(
    FuriHalBleProfileBase* profile,
    BleNusRxCallback callback,
    void* context);

/* Reports hosts coming and going; shares the context of the rx callback */
void ble_profile_nus_set_link_callback(FuriHalBleProfileBase* profile, BleNusLinkCallback callback);

bool ble_profile_nus_tx(FuriHalBleProfileBase* profile, const uint8_t* data, uint16_t size);
