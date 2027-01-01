#include "ami_tool_i.h"
#include "ami_tool_screen.h"

#include <string.h>
#include <notification/notification_messages.h>

/* A reader left on the tag authenticates over and over; report it once */
#define AMI_TOOL_EMULATION_AUTH_QUIET_MS   2000U
/* A write is reported once the tag data has stopped changing */
#define AMI_TOOL_EMULATION_WRITE_SETTLE_MS 600U

/*
 * NFC operations vibrate and blink; everything else only blinks. The sequences
 * respect the user's vibration and LED settings.
 */
void ami_tool_blink(AmiToolApp* app, bool success) {
    furi_assert(app);
    notification_message(
        app->notifications, success ? &sequence_blink_green_100 : &sequence_blink_red_100);
}

void ami_tool_notify(AmiToolApp* app, bool success) {
    furi_assert(app);
    notification_message(
        app->notifications, success ? &sequence_single_vibro : &sequence_double_vibro);
    ami_tool_blink(app, success);
}

/* FNV-1a over the tag memory of the running listener */
static uint32_t ami_tool_emulation_hash(AmiToolApp* app) {
    const MfUltralightData* data =
        nfc_listener_get_data(app->emulation_listener, NfcProtocolMfUltralight);
    const uint8_t* bytes = (const uint8_t*)data->page;
    size_t size = (size_t)data->pages_total * MF_ULTRALIGHT_PAGE_SIZE;

    uint32_t hash = 2166136261UL;
    for(size_t i = 0; i < size; i++) {
        hash = (hash ^ bytes[i]) * 16777619UL;
    }
    return hash;
}

/* Call once the listener exists, before it starts */
void ami_tool_emulation_monitor_reset(AmiToolApp* app) {
    app->emulation_auth_count = 0;
    app->emulation_auth_seen = 0;
    app->emulation_auth_tick = 0;
    app->emulation_write_pending = false;
    app->emulation_hash = ami_tool_emulation_hash(app);
}

void ami_tool_emulation_monitor_tick(AmiToolApp* app) {
    if(!app->emulation_listener) return;
    uint32_t now = furi_get_tick();

    uint32_t auth_count = app->emulation_auth_count;
    if(auth_count != app->emulation_auth_seen) {
        bool quiet_before = app->emulation_auth_seen == 0 ||
                            (now - app->emulation_auth_tick) >
                                furi_ms_to_ticks(AMI_TOOL_EMULATION_AUTH_QUIET_MS);
        app->emulation_auth_seen = auth_count;
        app->emulation_auth_tick = now;
        if(quiet_before) ami_tool_notify(app, true);
    }

    uint32_t hash = ami_tool_emulation_hash(app);
    if(hash != app->emulation_hash) {
        app->emulation_hash = hash;
        app->emulation_change_tick = now;
        app->emulation_write_pending = true;
    } else if(
        app->emulation_write_pending && (now - app->emulation_change_tick) >
                                            furi_ms_to_ticks(AMI_TOOL_EMULATION_WRITE_SETTLE_MS)) {
        app->emulation_write_pending = false;
        ami_tool_notify(app, true);
    }
}

/*
 * The standard submenu ignores Left and Right. This view draws nothing and sits
 * on top of it in a ViewStack, turning those keys into page events. Every other
 * key falls through to the submenu.
 */
static bool ami_tool_menu_keys_input(InputEvent* event, void* context) {
    AmiToolApp* app = context;
    if((event->key != InputKeyLeft) && (event->key != InputKeyRight)) {
        return false;
    }
    if((event->type == InputTypeShort) || (event->type == InputTypeRepeat)) {
        view_dispatcher_send_custom_event(
            app->view_dispatcher,
            (event->key == InputKeyLeft) ? AmiToolEventPageLeft : AmiToolEventPageRight);
    }
    return true;
}

View* ami_tool_menu_keys_alloc(AmiToolApp* app) {
    View* view = ami_tool_header_alloc();
    view_set_context(view, app);
    view_set_input_callback(view, ami_tool_menu_keys_input);
    return view;
}

/* Starts a new menu; add the items, then switch to AmiToolViewMenu */
void ami_tool_ui_menu(AmiToolApp* app, const char* title, const char* tag) {
    submenu_reset(app->submenu);
    /* Reserves the room that the header is drawn over */
    submenu_set_header(app->submenu, " ");
    ami_tool_header_set(app->menu_keys, title, tag);
}

/* Titles the widget page; its content starts below the header */
void ami_tool_ui_info(AmiToolApp* app, const char* title, const char* tag) {
    ami_tool_header_set(app->info_header, title, tag);
}

void ami_tool_ui_status(
    AmiToolApp* app,
    const char* title,
    const char* heading,
    const char* body,
    const char* hint) {
    ami_tool_screen_show(app->screen, title, heading, body, hint);
    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewStatus);
}

void ami_tool_ui_message(AmiToolApp* app, const char* title, const char* message) {
    char heading[40] = {0};
    const char* body = strchr(message, '\n');
    size_t length = body ? (size_t)(body - message) : strlen(message);
    memcpy(heading, message, MIN(length, sizeof(heading) - 1));

    ami_tool_ui_status(app, title, heading, body ? body + 1 : NULL, NULL);
    ami_tool_screen_set_ok(app->screen, AmiToolEventScreenOk);
}
