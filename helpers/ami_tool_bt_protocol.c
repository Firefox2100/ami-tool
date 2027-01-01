#include "ami_tool_bt_protocol.h"

#include <string.h>

/* A dump may leave out PWD and PACK, which are derived from the UID anyway */
#define AMI_TOOL_BT_DUMP_MIN (532U)

/* AmiTool's own commands */
#define AMI_TOOL_BT_OWN_PREFIX   (0xA2U)
#define AMI_TOOL_BT_OWN_GENERATE (0xB0U)
#define AMI_TOOL_BT_OWN_UID      (0xB1U)

/* AmiLoop frame: 02 LEN payload XOR 03 */
#define AMILOOP_START        (0x02U)
#define AMILOOP_END          (0x03U)
#define AMILOOP_OVERHEAD     (4U)
#define AMILOOP_WRITE        (0x87U)
#define AMILOOP_VERSION      (0x89U)
#define AMILOOP_SET_MODE     (0x8AU)
#define AMILOOP_RESET        (0x8FU)
#define AMILOOP_BLOCK        (128U)
#define AMILOOP_VERSION_TEXT "AmiLoop_FW_V1.0.7"

/* Pixl.js message: command, status, 16 bit chunk number, data */
#define PIXL_HEADER             (4U)
#define PIXL_VERSION            (0x01U)
#define PIXL_DFU                (0x02U)
#define PIXL_FIRST_FILE_COMMAND (0x10U)
#define PIXL_OPEN               (0x12U)
#define PIXL_CLOSE              (0x13U)
#define PIXL_WRITE              (0x15U)
#define PIXL_LAST_FILE_COMMAND  (0x1AU)
#define PIXL_OK                 (0x00U)
#define PIXL_ERROR              (0x01U)
#define PIXL_FILE_ID            (0x01U)
#define PIXL_VERSION_TEXT       "AmiTool"

static void ami_tool_bt_upload_reset(AmiToolBtUpload* upload) {
    memset(upload->dump, 0, sizeof(upload->dump));
    upload->length = 0;
    upload->next_index = 0;
    upload->open = false;
}

static bool ami_tool_bt_upload_append(AmiToolBtUpload* upload, const uint8_t* data, size_t size) {
    if(size > sizeof(upload->dump) - upload->length) {
        return false;
    }
    memcpy(upload->dump + upload->length, data, size);
    upload->length += size;
    return true;
}

static void
    ami_tool_bt_amiloop_reply(AmiToolBtResult* result, const uint8_t* payload, uint8_t size) {
    uint8_t checksum = size;
    result->reply[0] = AMILOOP_START;
    result->reply[1] = size;
    for(uint8_t i = 0; i < size; i++) {
        result->reply[2 + i] = payload[i];
        checksum ^= payload[i];
    }
    result->reply[2 + size] = checksum;
    result->reply[3 + size] = AMILOOP_END;
    result->reply_size = size + AMILOOP_OVERHEAD;
}

static void ami_tool_bt_amiloop_status(AmiToolBtResult* result, bool ok) {
    const uint8_t status = ok ? 0x00 : 0x01;
    ami_tool_bt_amiloop_reply(result, &status, sizeof(status));
}

/* Payload: command, last flag, frame index, up to 128 bytes of the dump */
static void ami_tool_bt_amiloop_write(
    AmiToolBtUpload* upload,
    const uint8_t* payload,
    size_t size,
    AmiToolBtResult* result) {
    if(size < 3) {
        result->upload_failed = true;
        ami_tool_bt_amiloop_status(result, false);
        return;
    }

    const bool last = payload[1] != 0;
    const uint8_t index = payload[2];
    if(index == 0) {
        ami_tool_bt_upload_reset(upload);
    }

    const size_t data_size = size - 3;
    if(index != upload->next_index || data_size > AMILOOP_BLOCK ||
       !ami_tool_bt_upload_append(upload, payload + 3, data_size)) {
        result->upload_failed = true;
        ami_tool_bt_amiloop_status(result, false);
        return;
    }
    upload->next_index++;

    if(last && upload->length < AMI_TOOL_BT_DUMP_MIN) {
        result->upload_failed = true;
        ami_tool_bt_amiloop_status(result, false);
        return;
    }
    if(last) {
        result->action = AmiToolBtActionEmulateDump;
    } else {
        result->upload_progressed = true;
    }
    ami_tool_bt_amiloop_status(result, true);
}

static bool ami_tool_bt_is_amiloop(const uint8_t* data, size_t size) {
    return size > AMILOOP_OVERHEAD && data[0] == AMILOOP_START &&
           (size_t)data[1] + AMILOOP_OVERHEAD == size && data[size - 1] == AMILOOP_END;
}

static void ami_tool_bt_handle_amiloop(
    AmiToolBtUpload* upload,
    const uint8_t* data,
    size_t size,
    AmiToolBtResult* result) {
    result->amiloop = true;

    uint8_t checksum = 0;
    for(size_t i = 1; i < size - 2; i++) {
        checksum ^= data[i];
    }
    if(checksum != data[size - 2]) {
        ami_tool_bt_amiloop_status(result, false);
        return;
    }

    const uint8_t* payload = data + 2;
    switch(payload[0]) {
    case AMILOOP_VERSION:
        ami_tool_bt_amiloop_reply(
            result, (const uint8_t*)AMILOOP_VERSION_TEXT, strlen(AMILOOP_VERSION_TEXT));
        break;
    case AMILOOP_WRITE:
        ami_tool_bt_amiloop_write(upload, payload, data[1], result);
        break;
    case AMILOOP_SET_MODE:
    case AMILOOP_RESET:
        /* Nothing to change here, but the client waits for an answer */
        ami_tool_bt_amiloop_status(result, true);
        break;
    default:
        ami_tool_bt_amiloop_status(result, false);
        break;
    }
}

static void ami_tool_bt_pixl_reply(AmiToolBtResult* result, uint8_t command, uint8_t status) {
    memset(result->reply, 0, PIXL_HEADER);
    result->reply[0] = command;
    result->reply[1] = status;
    result->reply_size = PIXL_HEADER;
}

static void ami_tool_bt_handle_pixl(
    AmiToolBtUpload* upload,
    const uint8_t* data,
    size_t size,
    AmiToolBtResult* result) {
    const uint8_t command = data[0];
    ami_tool_bt_pixl_reply(result, command, PIXL_OK);

    switch(command) {
    case PIXL_VERSION: {
        const uint8_t length = strlen(PIXL_VERSION_TEXT);
        result->reply[PIXL_HEADER] = length;
        result->reply[PIXL_HEADER + 1] = 0;
        memcpy(result->reply + PIXL_HEADER + 2, PIXL_VERSION_TEXT, length);
        result->reply_size = PIXL_HEADER + 2 + length;
        break;
    }
    case PIXL_OPEN:
        /* The path is ignored: whatever is written is emulated on close */
        ami_tool_bt_upload_reset(upload);
        upload->open = true;
        result->upload_progressed = true;
        result->reply[PIXL_HEADER] = PIXL_FILE_ID;
        result->reply_size = PIXL_HEADER + 1;
        break;
    case PIXL_WRITE:
        /*
         * Real Pixl.js answers only the last chunk, but TagMo waits for an
         * answer before sending the next one, so every chunk gets one.
         */
        if(!upload->open || size <= PIXL_HEADER + 1 ||
           !ami_tool_bt_upload_append(upload, data + PIXL_HEADER + 1, size - PIXL_HEADER - 1)) {
            upload->open = false;
            result->upload_failed = true;
            result->reply[1] = PIXL_ERROR;
        } else {
            result->upload_progressed = true;
        }
        break;
    case PIXL_CLOSE:
        if(upload->open && upload->length >= AMI_TOOL_BT_DUMP_MIN) {
            result->action = AmiToolBtActionEmulateDump;
        } else {
            result->upload_failed = true;
            result->reply[1] = PIXL_ERROR;
        }
        upload->open = false;
        break;
    default:
        result->reply[1] = PIXL_ERROR;
        break;
    }
}

void ami_tool_bt_protocol_handle(
    AmiToolBtUpload* upload,
    const uint8_t* data,
    size_t size,
    AmiToolBtResult* result) {
    memset(result, 0, sizeof(AmiToolBtResult));
    if(!upload || !data || size < 2) {
        return;
    }

    if(data[0] == AMI_TOOL_BT_OWN_PREFIX) {
        if(data[1] == AMI_TOOL_BT_OWN_GENERATE && size >= 2 + AMI_TOOL_BT_ID_LEN) {
            result->action = AmiToolBtActionGenerate;
            memcpy(result->id, data + 2, AMI_TOOL_BT_ID_LEN);
        } else if(data[1] == AMI_TOOL_BT_OWN_UID) {
            result->action = AmiToolBtActionUidQuery;
        }
    } else if(ami_tool_bt_is_amiloop(data, size)) {
        ami_tool_bt_handle_amiloop(upload, data, size, result);
    } else if(size >= PIXL_HEADER && data[1] == 0) {
        /* A request always carries status 0 */
        if(data[0] == PIXL_VERSION || data[0] == PIXL_DFU ||
           (data[0] >= PIXL_FIRST_FILE_COMMAND && data[0] <= PIXL_LAST_FILE_COMMAND)) {
            ami_tool_bt_handle_pixl(upload, data, size, result);
        }
    }
}

void ami_tool_bt_protocol_fail(AmiToolBtResult* result) {
    if(result->amiloop) {
        ami_tool_bt_amiloop_status(result, false);
    } else {
        result->reply[1] = PIXL_ERROR;
    }
}
