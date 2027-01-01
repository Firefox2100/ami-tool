/*
 * Messages accepted over the Nordic UART Service. See docs/BLE Protocol.md.
 * Nothing here touches Bluetooth: one written value goes in, and out come the
 * reply and what the app should do.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ble_nus.h"

#define AMI_TOOL_BT_DUMP_SIZE (540U)
#define AMI_TOOL_BT_ID_LEN    (8U)

typedef struct {
    uint8_t dump[AMI_TOOL_BT_DUMP_SIZE];
    size_t length;
    uint8_t next_index; /* AmiLoop frame expected next */
    bool open; /* A Pixl.js file is open */
} AmiToolBtUpload;

typedef enum {
    AmiToolBtActionNone,
    AmiToolBtActionEmulateDump, /* upload->dump is complete */
    AmiToolBtActionGenerate, /* id holds the amiibo to generate */
    AmiToolBtActionUidQuery,
} AmiToolBtAction;

typedef struct {
    AmiToolBtAction action;
    uint8_t id[AMI_TOOL_BT_ID_LEN];
    uint8_t reply[BLE_NUS_TX_MAX];
    uint8_t reply_size; /* 0 sends nothing */
    bool amiloop;
    bool upload_progressed; /* More of a dump is in upload */
    bool upload_failed;
} AmiToolBtResult;

void ami_tool_bt_protocol_handle(
    AmiToolBtUpload* upload,
    const uint8_t* data,
    size_t size,
    AmiToolBtResult* result);

/* Turns the reply to an upload into an error, for a dump that could not be used */
void ami_tool_bt_protocol_fail(AmiToolBtResult* result);
