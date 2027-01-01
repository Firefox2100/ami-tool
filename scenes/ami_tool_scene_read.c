#include "ami_tool_i.h"
#include "../helpers/ami_tool_screen.h"
#include <string.h>
#include <stdio.h>
#include <furi_hal.h>
#include <furi_hal_nfc.h>

#define AMI_TOOL_READ_THREAD_STACK_SIZE 2048

static void ami_tool_scene_read_reset_result(AmiToolApp* app) {
    furi_assert(app);
    app->read_result.type = AmiToolReadResultNone;
    app->read_result.error = MfUltralightErrorNone;
    app->read_result.tag_type = MfUltralightTypeOrigin;
    app->read_result.uid_len = 0;
    memset(app->read_result.uid, 0, sizeof(app->read_result.uid));
    app->tag_data_valid = false;
    memset(&app->tag_password, 0, sizeof(app->tag_password));
    app->tag_password_valid = false;
}

static void ami_tool_scene_read_stop_thread(AmiToolApp* app) {
    if(app->read_thread) {
        furi_thread_join(app->read_thread);
        furi_thread_free(app->read_thread);
        app->read_thread = NULL;
    }
}

static const char* ami_tool_scene_read_error_to_string(MfUltralightError error) {
    switch(error) {
    case MfUltralightErrorNone:
        return "No error";
    case MfUltralightErrorNotPresent:
        return "Tag lost during read.";
    case MfUltralightErrorProtocol:
        return "Protocol error while reading.";
    case MfUltralightErrorAuth:
        return "Authentication failed.";
    case MfUltralightErrorTimeout:
        return "Timed out waiting for tag.";
    default:
        return "Unknown read error.";
    }
}

static const char* ami_tool_scene_read_type_to_string(MfUltralightType type) {
    switch(type) {
    case MfUltralightTypeOrigin:
        return "Ultralight";
    case MfUltralightTypeNTAG203:
        return "NTAG203";
    case MfUltralightTypeMfulC:
        return "Ultralight C";
    case MfUltralightTypeUL11:
        return "UL11";
    case MfUltralightTypeUL21:
        return "UL21";
    case MfUltralightTypeNTAG213:
        return "NTAG213";
    case MfUltralightTypeNTAG215:
        return "NTAG215";
    case MfUltralightTypeNTAG216:
        return "NTAG216";
    case MfUltralightTypeNTAGI2C1K:
        return "NTAG I2C 1K";
    case MfUltralightTypeNTAGI2C2K:
        return "NTAG I2C 2K";
    case MfUltralightTypeNTAGI2CPlus1K:
        return "NTAG I2C Plus 1K";
    case MfUltralightTypeNTAGI2CPlus2K:
        return "NTAG I2C Plus 2K";
    default:
        return "Unknown";
    }
}

static void ami_tool_scene_read_show_waiting(AmiToolApp* app) {
    ami_tool_ui_status(
        app, "Read", "Ready to scan", "Hold an NTAG215 to the back of the Flipper", "Back: cancel");
}

static void ami_tool_scene_read_show_wrong_type(AmiToolApp* app) {
    furi_string_printf(
        app->text_box_store,
        "This is %s. An NTAG215 is needed.",
        ami_tool_scene_read_type_to_string(app->read_result.tag_type));
    ami_tool_ui_status(
        app, "Read", "Wrong tag", furi_string_get_cstr(app->text_box_store), "OK: scan again");
    ami_tool_screen_set_ok(app->screen, AmiToolEventReadRetry);
}

static void ami_tool_scene_read_show_error(AmiToolApp* app) {
    ami_tool_ui_status(
        app,
        "Read",
        "Read failed",
        ami_tool_scene_read_error_to_string(app->read_result.error),
        "OK: scan again");
    ami_tool_screen_set_ok(app->screen, AmiToolEventReadRetry);
}

static int32_t ami_tool_scene_read_worker(void* context);
static void ami_tool_scene_read_show_info(AmiToolApp* app);

static void ami_tool_scene_read_start_worker(AmiToolApp* app) {
    if(app->read_thread) {
        return;
    }
    ami_tool_scene_read_reset_result(app);
    app->read_thread = furi_thread_alloc_ex(
        "AmiToolNfcRead", AMI_TOOL_READ_THREAD_STACK_SIZE, ami_tool_scene_read_worker, app);
    furi_thread_start(app->read_thread);
}

static int32_t ami_tool_scene_read_worker(void* context) {
    AmiToolApp* app = context;
    MfUltralightData* data = mf_ultralight_alloc();
    bool waiting_for_tag = true;

    while(app->read_scene_active) {
        MfUltralightError error = mf_ultralight_poller_sync_read_card(app->nfc, data, NULL);

        if(!app->read_scene_active) {
            break;
        }

        if((error == MfUltralightErrorNotPresent) && waiting_for_tag) {
            furi_delay_ms(100);
            continue;
        }

        AmiToolReadResult result = {
            .type = AmiToolReadResultError,
            .error = error,
            .tag_type = MfUltralightTypeOrigin,
            .uid_len = 0,
        };

        AmiToolCustomEvent event = AmiToolEventReadError;

        if(error == MfUltralightErrorNone) {
            waiting_for_tag = false;
            const uint8_t* uid = mf_ultralight_get_uid(data, &result.uid_len);
            if(uid && result.uid_len > 0) {
                if(result.uid_len > sizeof(result.uid)) {
                    result.uid_len = sizeof(result.uid);
                }
                memcpy(result.uid, uid, result.uid_len);
            }
            result.tag_type = data->type;

            if(data->type != MfUltralightTypeNTAG215) {
                result.type = AmiToolReadResultWrongType;
                event = AmiToolEventReadWrongType;
            } else {
                if(app->tag_data) {
                    mf_ultralight_copy(app->tag_data, data);
                    app->tag_data_valid = true;
                    if(app->tag_data->pages_total > 0) {
                        size_t pack_page = app->tag_data->pages_total - 1;
                        memcpy(
                            app->tag_pack,
                            app->tag_data->page[pack_page].data,
                            sizeof(app->tag_pack));
                        app->tag_pack_valid = true;
                    }
                }
                ami_tool_store_uid(app, result.uid, result.uid_len);

                if(ami_tool_compute_password_from_uid(
                       uid, result.uid_len, &app->tag_password)) {
                    app->tag_password_valid = true;
                } else {
                    app->tag_password_valid = false;
                    memset(&app->tag_password, 0, sizeof(app->tag_password));
                }

                ami_tool_restore_hidden_pages(app);

                result.type = AmiToolReadResultSuccess;
                result.error = MfUltralightErrorNone;
                event = AmiToolEventReadSuccess;
            }
        } else {
            result.type = AmiToolReadResultError;
            event = AmiToolEventReadError;
        }

        app->read_result = result;
        view_dispatcher_send_custom_event(app->view_dispatcher, event);
        break;
    }

    mf_ultralight_free(data);
    return 0;
}

void ami_tool_scene_read_on_enter(void* context) {
    AmiToolApp* app = context;

    app->read_scene_active = true;
    ami_tool_scene_read_reset_result(app);
    ami_tool_scene_read_show_waiting(app);
    ami_tool_scene_read_start_worker(app);
}

bool ami_tool_scene_read_on_event(void* context, SceneManagerEvent event) {
    AmiToolApp* app = context;

    if(event.type == SceneManagerEventTypeCustom) {
        if(ami_tool_info_handle_action_event(app, event.event)) {
            return true;
        }
        switch(event.event) {
        case AmiToolEventReadRetry:
            app->read_scene_active = true;
            ami_tool_scene_read_show_waiting(app);
            ami_tool_scene_read_start_worker(app);
            return true;
        case AmiToolEventReadSuccess:
            ami_tool_notify(app, true);
            ami_tool_scene_read_stop_thread(app);
            app->read_scene_active = false;
            ami_tool_scene_read_show_info(app);
            return true;
        case AmiToolEventReadWrongType:
            ami_tool_notify(app, false);
            ami_tool_scene_read_stop_thread(app);
            ami_tool_scene_read_show_wrong_type(app);
            return true;
        case AmiToolEventReadError:
            ami_tool_notify(app, false);
            ami_tool_scene_read_stop_thread(app);
            ami_tool_scene_read_show_error(app);
            return true;
        default:
            break;
        }
    } else if(event.type == SceneManagerEventTypeBack) {
        if(ami_tool_info_handle_back(app)) {
            return true;
        }
        app->read_scene_active = false;
        furi_hal_nfc_abort();
        ami_tool_scene_read_stop_thread(app);
        return false;
    }

    return false;
}

void ami_tool_scene_read_on_exit(void* context) {
    AmiToolApp* app = context;
    app->read_scene_active = false;
    furi_hal_nfc_abort();
    ami_tool_scene_read_stop_thread(app);
    ami_tool_info_stop_emulation(app);
    ami_tool_info_abort_write(app);
    app->info_actions_visible = false;
    app->info_action_message_visible = false;
}
static void ami_tool_scene_read_show_info(AmiToolApp* app) {
    char id_hex[17] = {0};
    bool has_id =
        ami_tool_extract_amiibo_id(app->tag_data_valid ? app->tag_data : NULL, id_hex, sizeof(id_hex));
    ami_tool_info_show_page(app, has_id ? id_hex : NULL, true);
}
