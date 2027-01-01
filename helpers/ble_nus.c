#include "ble_nus.h"

#include <string.h>

#include <furi.h>
#include <furi_hal_version.h>
#include <furi_ble/event_dispatcher.h>
#include <furi_ble/gatt.h>
#include <ble/core/auto/ble_types.h>
#include <ble/core/ble_defs.h>
#include <ble/core/ble_std.h>
#include <gap.h>

/* 6e40000x-b5a3-f393-e0a9-e50e24dcca9e, least significant byte first */
#define BLE_NUS_UUID(x) \
    {0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0, 0x93, 0xf3, 0xa3, 0xb5, (x), 0x00, 0x40, 0x6e}

/* Service, two characteristics of two records each, and the notify descriptor */
#define BLE_NUS_ATTRIBUTE_RECORDS (8U)

#define BLE_NUS_CONNECTION_INTERVAL_MIN (0x06)
#define BLE_NUS_CONNECTION_INTERVAL_MAX (0x24)

/* The SDK does not ship ST's event framing headers, so declare the parts used */
typedef struct __attribute__((packed)) {
    uint8_t type;
    uint8_t data[];
} BleNusUartPacket;

typedef struct __attribute__((packed)) {
    uint8_t event;
    uint8_t length;
    uint8_t data[];
} BleNusEventPacket;

typedef struct __attribute__((packed)) {
    uint16_t code;
    uint8_t data[];
} BleNusCoreEvent;

#define BLE_NUS_ATTRIBUTE_MODIFIED_EVENT (0x0C01U)
#define BLE_NUS_NUMERIC_COMPARISON_EVENT (0x0409U)

/* Standard HCI events, seen here before the firmware handles them */
#define BLE_NUS_HCI_DISCONNECTION_EVENT        (0x05U)
#define BLE_NUS_HCI_LE_META_EVENT              (0x3EU)
#define BLE_NUS_HCI_LE_CONNECTION_COMPLETE     (0x01U)
#define BLE_NUS_HCI_LE_ENHANCED_CONNECT_COMPLETE (0x0AU)

typedef struct {
    uint16_t size;
    uint8_t data[BLE_NUS_TX_MAX];
} BleNusValue;

typedef struct {
    FuriHalBleProfileBase base;
    GapSvcEventHandler* event_handler;
    uint16_t service;
    BleGattCharacteristicInstance rx;
    BleGattCharacteristicInstance tx;
    BleNusValue tx_value;
    BleNusRxCallback callback;
    BleNusLinkCallback link_callback;
    void* context;
} BleProfileNus;

static const uint8_t ble_nus_service_uuid[] = BLE_NUS_UUID(1);

static bool ble_nus_tx_data(const void* context, const uint8_t** data, uint16_t* length) {
    if(!data) {
        *length = BLE_NUS_TX_MAX;
        return false;
    }
    const BleNusValue* value = context;
    *data = value ? value->data : NULL;
    *length = value ? value->size : 0;
    return false;
}

/* Client to Flipper */
static const BleGattCharacteristicParams ble_nus_rx_char = {
    .name = "nus_rx",
    .data_prop_type = FlipperGattCharacteristicDataFixed,
    .data.fixed.length = BLE_NUS_RX_MAX,
    .uuid.Char_UUID_128 = BLE_NUS_UUID(2),
    .uuid_type = UUID_TYPE_128,
    .char_properties = CHAR_PROP_WRITE | CHAR_PROP_WRITE_WITHOUT_RESP,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_NOTIFY_ATTRIBUTE_WRITE,
    .is_variable = CHAR_VALUE_LEN_VARIABLE,
};

/* Flipper to client */
static const BleGattCharacteristicParams ble_nus_tx_char = {
    .name = "nus_tx",
    .data_prop_type = FlipperGattCharacteristicDataCallback,
    .data.callback.fn = ble_nus_tx_data,
    .uuid.Char_UUID_128 = BLE_NUS_UUID(3),
    .uuid_type = UUID_TYPE_128,
    .char_properties = CHAR_PROP_NOTIFY,
    .security_permissions = ATTR_PERMISSION_NONE,
    .gatt_evt_mask = GATT_DONT_NOTIFY_EVENTS,
    .is_variable = CHAR_VALUE_LEN_VARIABLE,
};

static BleEventAckStatus ble_nus_event_handler(void* event, void* context) {
    BleProfileNus* profile = context;
    const BleNusEventPacket* packet =
        (const BleNusEventPacket*)(((const BleNusUartPacket*)event)->data);
    /* Not acknowledged: the firmware still has to act on these */
    if(profile->link_callback) {
        if(packet->event == BLE_NUS_HCI_DISCONNECTION_EVENT) {
            profile->link_callback(false, profile->context);
        } else if(
            packet->event == BLE_NUS_HCI_LE_META_EVENT &&
            (packet->data[0] == BLE_NUS_HCI_LE_CONNECTION_COMPLETE ||
             packet->data[0] == BLE_NUS_HCI_LE_ENHANCED_CONNECT_COMPLETE) &&
            packet->data[1] == 0) {
            profile->link_callback(true, profile->context);
        }
    }
    if(packet->event != HCI_VENDOR_SPECIFIC_DEBUG_EVT_CODE) {
        return BleEventNotAck;
    }

    const BleNusCoreEvent* core = (const BleNusCoreEvent*)packet->data;
    /*
     * A host asked to pair, which this service has no use for. Left to the
     * firmware, that opens a code prompt which holds up the whole BLE stack, and
     * leaving the screen then freezes the Flipper. Swallowing the request lets it
     * time out on the host instead.
     */
    if(core->code == BLE_NUS_NUMERIC_COMPARISON_EVENT) {
        return BleEventAckFlowEnable;
    }
    if(core->code != BLE_NUS_ATTRIBUTE_MODIFIED_EVENT) {
        return BleEventNotAck;
    }

    const aci_gatt_attribute_modified_event_rp0* modified =
        (const aci_gatt_attribute_modified_event_rp0*)core->data;
    /* The value attribute follows the characteristic declaration */
    if(modified->Attr_Handle != profile->rx.handle + 1) {
        return BleEventNotAck;
    }

    if(profile->callback) {
        profile->callback(modified->Attr_Data, modified->Attr_Data_Length, profile->context);
    }
    return BleEventAckFlowEnable;
}

static FuriHalBleProfileBase* ble_nus_start(FuriHalBleProfileParams params) {
    UNUSED(params);

    BleProfileNus* profile = malloc(sizeof(BleProfileNus));
    memset(profile, 0, sizeof(BleProfileNus));
    profile->base.config = ble_profile_nus;
    profile->event_handler =
        ble_event_dispatcher_register_svc_handler(ble_nus_event_handler, profile);

    ble_gatt_service_add(
        UUID_TYPE_128,
        (const Service_UUID_t*)ble_nus_service_uuid,
        PRIMARY_SERVICE,
        BLE_NUS_ATTRIBUTE_RECORDS,
        &profile->service);
    ble_gatt_characteristic_init(profile->service, &ble_nus_rx_char, &profile->rx);
    ble_gatt_characteristic_init(profile->service, &ble_nus_tx_char, &profile->tx);

    return &profile->base;
}

static void ble_nus_stop(FuriHalBleProfileBase* base) {
    furi_check(base);
    furi_check(base->config == ble_profile_nus);

    BleProfileNus* profile = (BleProfileNus*)base;
    ble_event_dispatcher_unregister_svc_handler(profile->event_handler);
    ble_gatt_characteristic_delete(profile->service, &profile->rx);
    ble_gatt_characteristic_delete(profile->service, &profile->tx);
    ble_gatt_service_delete(profile->service);
    free(profile);
}

static void ble_nus_get_config(GapConfig* config, FuriHalBleProfileParams params) {
    UNUSED(params);
    furi_check(config);

    memset(config, 0, sizeof(GapConfig));
    memcpy(config->mac_address, furi_hal_version_get_ble_mac(), sizeof(config->mac_address));
    /*
     * An address of its own. A host that has paired with the Flipper at this
     * address before would try to encrypt and drop the link, and cached services
     * from another profile would be wrong.
     */
    config->mac_address[0] ^= 0x4E; /* 'N' */
    config->mac_address[1] ^= 0x55; /* 'U' */
    config->mac_address[2] += 2;

    config->adv_service.UUID_Type = UUID_TYPE_128;
    memcpy(
        config->adv_service.Service_UUID_128, ble_nus_service_uuid, sizeof(ble_nus_service_uuid));

    /*
     * The 128 bit service UUID leaves five characters for the name. "Pixl " is
     * what TagMo recognises as Pixl.js.
     */
    snprintf(
        config->adv_name,
        sizeof(config->adv_name),
        "%cPixl ",
        furi_hal_version_get_ble_local_device_name_ptr()[0]);

    config->pairing_method = GapPairingNone;
    config->conn_param.conn_int_min = BLE_NUS_CONNECTION_INTERVAL_MIN;
    config->conn_param.conn_int_max = BLE_NUS_CONNECTION_INTERVAL_MAX;
}

static const FuriHalBleProfileTemplate ble_nus_template = {
    .start = ble_nus_start,
    .stop = ble_nus_stop,
    .get_gap_config = ble_nus_get_config,
};

const FuriHalBleProfileTemplate* const ble_profile_nus = &ble_nus_template;

void ble_profile_nus_set_rx_callback(
    FuriHalBleProfileBase* base,
    BleNusRxCallback callback,
    void* context) {
    furi_check(base);
    furi_check(base->config == ble_profile_nus);

    BleProfileNus* profile = (BleProfileNus*)base;
    profile->context = context;
    profile->callback = callback;
}

void ble_profile_nus_set_link_callback(
    FuriHalBleProfileBase* base,
    BleNusLinkCallback callback) {
    furi_check(base);
    furi_check(base->config == ble_profile_nus);

    ((BleProfileNus*)base)->link_callback = callback;
}

bool ble_profile_nus_tx(FuriHalBleProfileBase* base, const uint8_t* data, uint16_t size) {
    furi_check(base);
    furi_check(base->config == ble_profile_nus);

    if(!data || size > BLE_NUS_TX_MAX) {
        return false;
    }

    BleProfileNus* profile = (BleProfileNus*)base;
    memcpy(profile->tx_value.data, data, size);
    profile->tx_value.size = size;
    /* Returns true on failure */
    return !ble_gatt_characteristic_update(profile->service, &profile->tx, &profile->tx_value);
}
