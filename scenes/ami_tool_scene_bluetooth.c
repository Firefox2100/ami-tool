#include "ami_tool_i.h"
#include "../helpers/ami_tool_bt_protocol.h"
#include "../helpers/ami_tool_screen.h"
#include "../helpers/ble_nus.h"

#include <stdio.h>
#include <string.h>

#include <furi_hal_bt.h>
#include <notification/notification_messages.h>

/* Clients wait for a reply before sending more, so a short queue is enough */
#define AMI_TOOL_BT_QUEUE_DEPTH  (6U)

typedef struct {
    uint16_t size;
    uint8_t data[BLE_NUS_RX_MAX];
} AmiToolBtPacket;

/* Kept on the heap: the app stack is only 2 KB */
struct AmiToolBtSession {
    FuriMessageQueue* queue;
    AmiToolBtPacket incoming; /* BLE thread only */
    AmiToolBtPacket current; /* app thread only */
    AmiToolBtUpload upload;
    volatile bool linked; /* Written by the BLE thread */
    bool shown_linked; /* What the screen says */
};

static void ami_tool_scene_bluetooth_send(AmiToolApp* app, const uint8_t* data, size_t size) {
    if(!app->bt_profile || size == 0) {
        return;
    }
    ble_profile_nus_tx(app->bt_profile, data, size);
}

static void ami_tool_scene_bluetooth_send_uid_response(AmiToolApp* app) {
    /* B1 A2, then the UID, or a single zero when no tag is loaded */
    uint8_t response[2 + sizeof(app->last_uid)] = {0xB1, 0xA2};
    size_t response_size = 3;

    if(app->tag_data_valid && app->last_uid_valid && app->last_uid_len > 0) {
        size_t uid_len = MIN(app->last_uid_len, sizeof(app->last_uid));
        memcpy(response + 2, app->last_uid, uid_len);
        response_size = 2 + uid_len;
    }

    ami_tool_scene_bluetooth_send(app, response, response_size);
}

static bool ami_tool_scene_bluetooth_prepare_dump(AmiToolApp* app, const char* id_hex) {
    if(!ami_tool_has_retail_key(app) &&
       ami_tool_load_retail_key(app) != AmiToolRetailKeyStatusOk) {
        return false;
    }

    const char* error_message = NULL;
    return ami_tool_info_build_dump(app, id_hex, &error_message);
}

static void ami_tool_scene_bluetooth_show(
    AmiToolApp* app,
    const char* heading,
    const char* body,
    const char* hint) {
    ami_tool_ui_status(app, "Bluetooth", heading, body, hint);
}

/* The screen between transfers */
static void ami_tool_scene_bluetooth_show_idle(AmiToolApp* app, bool connected) {
    if(connected) {
        ami_tool_scene_bluetooth_show(app, "Connected", "Send an amiibo from your app", NULL);
    } else {
        ami_tool_scene_bluetooth_show(
            app, "Ready to connect", "In TagMo, connect to \"Pixl\"", NULL);
    }
}

static void ami_tool_scene_bluetooth_show_error(AmiToolApp* app, const char* heading) {
    ami_tool_scene_bluetooth_show(app, heading, "Please try again", NULL);
}

static void ami_tool_scene_bluetooth_show_progress(AmiToolApp* app, size_t received) {
    char count[24];
    snprintf(count, sizeof(count), "%u of %u bytes", received, AMI_TOOL_BT_DUMP_SIZE);
    ami_tool_scene_bluetooth_show(app, "Receiving", count, NULL);
    ami_tool_screen_set_progress(app->screen, received, AMI_TOOL_BT_DUMP_SIZE);
}

/* Emulates the loaded tag and shows which amiibo it is */
static bool ami_tool_scene_bluetooth_emulate(AmiToolApp* app) {
    ami_tool_info_stop_emulation(app);
    if(!ami_tool_info_start_emulation(app)) {
        return false;
    }
    /* The shared emulation screen, under this page's name */
    ami_tool_screen_set_title(app->screen, "Bluetooth");
    return true;
}

static void ami_tool_scene_bluetooth_handle_generate(AmiToolApp* app, const uint8_t* id) {
    static const uint8_t generate_ack[] = {0xB0, 0xA2};

    char id_hex[AMI_TOOL_BT_ID_LEN * 2 + 1] = {0};
    for(size_t i = 0; i < AMI_TOOL_BT_ID_LEN; i++) {
        snprintf(&id_hex[i * 2], sizeof(id_hex) - i * 2, "%02X", id[i]);
    }

    ami_tool_info_stop_emulation(app);
    ami_tool_scene_bluetooth_show(app, "Generating...", "This takes a moment", NULL);
    if(ami_tool_scene_bluetooth_prepare_dump(app, id_hex) &&
       ami_tool_scene_bluetooth_emulate(app)) {
        /* Generating only blinks, as it does elsewhere in the app */
        ami_tool_blink(app, true);
        ami_tool_scene_bluetooth_send(app, generate_ack, sizeof(generate_ack));
    } else {
        ami_tool_scene_bluetooth_show_error(app, "Generation failed");
        ami_tool_blink(app, false);
    }
}

/* Takes over a finished upload; a received tag vibrates like a scanned one */
static void
    ami_tool_scene_bluetooth_handle_dump(AmiToolApp* app, AmiToolBtResult* result) {
    struct AmiToolBtSession* session = app->bt_session;

    ami_tool_info_stop_emulation(app);
    const bool success =
        ami_tool_info_load_dump(app, session->upload.dump, session->upload.length) &&
        ami_tool_scene_bluetooth_emulate(app);
    if(!success) {
        ami_tool_scene_bluetooth_show_error(app, "Could not emulate");
        ami_tool_bt_protocol_fail(result);
    }
    ami_tool_notify(app, success);
}

static void ami_tool_scene_bluetooth_handle_packets(AmiToolApp* app) {
    struct AmiToolBtSession* session = app->bt_session;
    AmiToolBtResult result;

    while(session &&
          furi_message_queue_get(session->queue, &session->current, 0) == FuriStatusOk) {
        ami_tool_bt_protocol_handle(
            &session->upload, session->current.data, session->current.size, &result);

        if(result.upload_progressed) {
            ami_tool_scene_bluetooth_show_progress(app, session->upload.length);
        } else if(result.upload_failed) {
            ami_tool_scene_bluetooth_show_error(app, "Transfer failed");
            ami_tool_notify(app, false);
        }

        switch(result.action) {
        case AmiToolBtActionGenerate:
            ami_tool_scene_bluetooth_handle_generate(app, result.id);
            break;
        case AmiToolBtActionUidQuery:
            ami_tool_scene_bluetooth_send_uid_response(app);
            break;
        case AmiToolBtActionEmulateDump:
            ami_tool_scene_bluetooth_handle_dump(app, &result);
            break;
        case AmiToolBtActionNone:
            break;
        }

        ami_tool_scene_bluetooth_send(app, result.reply, result.reply_size);
    }
}

/* Brings the screen up to date after a host connects or leaves */
static void ami_tool_scene_bluetooth_handle_link(AmiToolApp* app) {
    struct AmiToolBtSession* session = app->bt_session;
    if(!session || session->linked == session->shown_linked) {
        return;
    }

    session->shown_linked = session->linked;
    ami_tool_screen_set_link(
        app->screen, session->shown_linked ? AmiToolLinkConnected : AmiToolLinkWaiting);
    notification_message(app->notifications, &sequence_blink_blue_100);

    /* An emulated tag stays up; anything half done is dropped with the link */
    if(!app->info_emulation_active) {
        memset(&session->upload, 0, sizeof(session->upload));
        ami_tool_scene_bluetooth_show_idle(app, session->shown_linked);
    }
}

/* BLE thread */
static void ami_tool_scene_bluetooth_link_callback(bool connected, void* context) {
    AmiToolApp* app = context;
    app->bt_session->linked = connected;
    view_dispatcher_send_custom_event(app->view_dispatcher, AmiToolEventBluetoothUpdate);
}

/* BLE thread: queue the bytes for the app thread */
static void
    ami_tool_scene_bluetooth_rx_callback(const uint8_t* data, uint16_t size, void* context) {
    AmiToolApp* app = context;
    struct AmiToolBtSession* session = app->bt_session;

    session->incoming.size = MIN(size, sizeof(session->incoming.data));
    memcpy(session->incoming.data, data, session->incoming.size);
    if(furi_message_queue_put(session->queue, &session->incoming, 0) == FuriStatusOk) {
        view_dispatcher_send_custom_event(app->view_dispatcher, AmiToolEventBluetoothData);
    }
}

static void ami_tool_scene_bluetooth_stop(AmiToolApp* app) {
    furi_assert(app);

    if(app->bt_profile) {
        ble_profile_nus_set_link_callback(app->bt_profile, NULL);
        ble_profile_nus_set_rx_callback(app->bt_profile, NULL, NULL);
        furi_hal_bt_stop_advertising();
        bt_disconnect(app->bt);
        bt_profile_restore_default(app->bt);
        app->bt_profile = NULL;
    }

    if(app->bt_session) {
        furi_message_queue_free(app->bt_session->queue);
        free(app->bt_session);
        app->bt_session = NULL;
    }

    ami_tool_info_stop_emulation(app);
    ami_tool_screen_set_link(app->screen, AmiToolLinkNone);
}

void ami_tool_scene_bluetooth_on_enter(void* context) {
    AmiToolApp* app = context;

    ami_tool_screen_set_link(app->screen, AmiToolLinkWaiting);
    ami_tool_scene_bluetooth_show_idle(app, false);

    app->bt_session = malloc(sizeof(struct AmiToolBtSession));
    memset(app->bt_session, 0, sizeof(struct AmiToolBtSession));
    app->bt_session->queue =
        furi_message_queue_alloc(AMI_TOOL_BT_QUEUE_DEPTH, sizeof(AmiToolBtPacket));

    bt_disconnect(app->bt);
    furi_delay_ms(200);
    app->bt_profile = bt_profile_start(app->bt, ble_profile_nus, NULL);
    if(app->bt_profile) {
        ble_profile_nus_set_rx_callback(
            app->bt_profile, ami_tool_scene_bluetooth_rx_callback, app);
        ble_profile_nus_set_link_callback(
            app->bt_profile, ami_tool_scene_bluetooth_link_callback);
        furi_hal_bt_start_advertising();
    } else {
        ami_tool_scene_bluetooth_show_error(app, "Bluetooth unavailable");
    }
}

bool ami_tool_scene_bluetooth_on_event(void* context, SceneManagerEvent event) {
    AmiToolApp* app = context;

    if(event.type == SceneManagerEventTypeCustom) {
        if(event.event == AmiToolEventBluetoothUpdate) {
            ami_tool_scene_bluetooth_handle_link(app);
            return true;
        } else if(event.event == AmiToolEventBluetoothData) {
            ami_tool_scene_bluetooth_handle_packets(app);
            return true;
        }
    } else if(event.type == SceneManagerEventTypeBack) {
        scene_manager_previous_scene(app->scene_manager);
        return true;
    }

    return false;
}

void ami_tool_scene_bluetooth_on_exit(void* context) {
    AmiToolApp* app = context;
    ami_tool_scene_bluetooth_stop(app);
}
