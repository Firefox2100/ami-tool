/*
 * The amiibo page: details, the actions menu and what those actions do.
 */
#include "../ami_tool_i.h"
#include "ami_tool_screen.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <furi_hal_nfc.h>
#include <nfc/nfc_device.h>
#include <nfc/protocols/mf_ultralight/mf_ultralight_listener.h>

#define AMI_TOOL_WRITE_THREAD_STACK_SIZE 2048
#define AMI_TOOL_NFC_EXTENSION           ".nfc"

typedef struct {
    const char* id;
    size_t id_length;
    FuriString* result;
    bool found;
} AmiToolInfoLookupContext;

static bool ami_tool_info_lookup_callback(void* context, size_t index, FuriString* line) {
    UNUSED(index);
    AmiToolInfoLookupContext* ctx = context;
    const char* raw = furi_string_get_cstr(line);
    /* The data files use lowercase IDs */
    if(strncasecmp(raw, ctx->id, ctx->id_length) == 0 && raw[ctx->id_length] == ':') {
        furi_string_set(ctx->result, line);
        ctx->found = true;
        return false;
    }
    return true;
}

bool ami_tool_info_lookup_entry(
    AmiToolApp* app,
    const char* path,
    const char* id_hex,
    FuriString* result,
    bool* asset_error) {
    *asset_error = false;
    if(!id_hex || id_hex[0] == '\0') {
        return false;
    }

    AmiToolInfoLookupContext context = {
        .id = id_hex,
        .id_length = strlen(id_hex),
        .result = result,
        .found = false,
    };
    *asset_error =
        !ami_tool_iterate_lines(app->storage, path, true, ami_tool_info_lookup_callback, &context);
    return context.found;
}

static void ami_tool_info_append_uid(AmiToolApp* app, FuriString* target) {
    if(!target || !app || !app->last_uid_valid || app->last_uid_len == 0) {
        return;
    }

    furi_string_cat(target, "UID: ");
    for(size_t i = 0; i < app->last_uid_len; i++) {
        furi_string_cat_printf(target, "%02X", app->last_uid[i]);
        if(i + 1 < app->last_uid_len) {
            furi_string_push_back(target, ' ');
        }
    }
    furi_string_push_back(target, '\n');
}

static void ami_tool_info_append_field(FuriString* buffer, const char* label, const char* value) {
    if(!label || !value) {
        return;
    }
    furi_string_cat_printf(buffer, "%s: %s\n", label, value);
}

static void ami_tool_info_append_releases(FuriString* buffer, const char* releases) {
    if(!buffer || !releases || releases[0] == '\0') {
        return;
    }

    furi_string_cat(buffer, "Released on:\n");
    size_t len = strlen(releases);
    char* temp = malloc(len + 1);
    if(!temp) {
        furi_string_cat_printf(buffer, "  %s\n", releases);
        return;
    }
    memcpy(temp, releases, len + 1);

    char* cursor = temp;
    while(*cursor) {
        char* entry = cursor;
        char* comma = strchr(cursor, ',');
        if(comma) {
            *comma = '\0';
            cursor = comma + 1;
        } else {
            cursor += strlen(cursor);
        }

        if(entry[0] == '\0') continue;
        char* sep = strchr(entry, '.');
        if(sep) {
            *sep = '\0';
            const char* region = entry;
            const char* date = sep + 1;
            if(*date == '\0') date = "unknown";
            furi_string_cat_printf(buffer, "  - %s: %s\n", region, date);
        } else {
            furi_string_cat_printf(buffer, "  - %s\n", entry);
        }
    }

    free(temp);
}

static void
    ami_tool_info_format_entry(AmiToolApp* app, const char* id_hex, const char* entry_line) {
    furi_assert(app);
    furi_string_reset(app->text_buffer);

    if(!entry_line || entry_line[0] == '\0') {
        return;
    }

    const char* data = strchr(entry_line, ':');
    if(!data) {
        furi_string_set(app->text_buffer, entry_line);
        return;
    }
    data++; // skip ':'
    while(*data == ' ')
        data++;

    size_t data_len = strlen(data);
    char* temp = malloc(data_len + 1);
    if(!temp) {
        furi_string_set(app->text_buffer, data);
        return;
    }
    memcpy(temp, data, data_len + 1);

    const char* fields[6] = {0};
    size_t field_count = 0;
    char* cursor = temp;
    if(*cursor != '\0') {
        fields[field_count++] = cursor;
    }

    while(*cursor && field_count < 6) {
        if(*cursor == '|') {
            *cursor = '\0';
            cursor++;
            if(*cursor == '\0') break;
            fields[field_count++] = cursor;
        } else {
            cursor++;
        }
    }

    const char* name = (field_count > 0 && fields[0]) ? fields[0] : "Unknown";
    const char* character = (field_count > 1 && fields[1]) ? fields[1] : "Unknown";
    const char* series = (field_count > 2 && fields[2]) ? fields[2] : "Unknown";
    const char* game_series = (field_count > 3 && fields[3]) ? fields[3] : "Unknown";
    const char* type = (field_count > 4 && fields[4]) ? fields[4] : "Unknown";
    const char* releases = (field_count > 5 && fields[5]) ? fields[5] : "N/A";

    furi_string_cat_printf(app->text_buffer, "\x1b#%s\n", name);
    ami_tool_info_append_uid(app, app->text_buffer);
    if(id_hex && id_hex[0] != '\0') {
        ami_tool_info_append_field(app->text_buffer, "ID", id_hex);
    }
    ami_tool_info_append_field(app->text_buffer, "Character", character);
    ami_tool_info_append_field(app->text_buffer, "Amiibo Series", series);
    ami_tool_info_append_field(app->text_buffer, "Game Series", game_series);
    ami_tool_info_append_field(app->text_buffer, "Type", type);
    ami_tool_info_append_releases(app->text_buffer, releases);

    free(temp);
}

bool ami_tool_info_get_name_for_id(AmiToolApp* app, const char* id_hex, FuriString* out_name) {
    if(!app || !out_name || !id_hex || id_hex[0] == '\0') {
        if(out_name) {
            furi_string_reset(out_name);
        }
        return false;
    }

    FuriString* entry = furi_string_alloc();
    bool asset_error = false;
    bool found = ami_tool_info_lookup_entry(
        app, APP_ASSETS_PATH("amiibo.dat"), id_hex, entry, &asset_error);

    if(found) {
        const char* raw = furi_string_get_cstr(entry);
        const char* data = raw;
        const char* colon = strchr(raw, ':');
        if(colon) {
            data = colon + 1;
            while(*data == ' ') {
                data++;
            }
        }
        const char* end = data;
        while(*end && *end != '|' && *end != '\r' && *end != '\n') {
            end++;
        }
        if(end > data) {
            furi_string_reset(out_name);
            furi_string_cat_printf(out_name, "%.*s", (int)(end - data), data);
        } else {
            furi_string_set(out_name, id_hex);
        }
    } else {
        furi_string_set(out_name, id_hex);
    }

    furi_string_free(entry);
    return found && furi_string_size(out_name) > 0;
}

static void ami_tool_info_widget_callback(GuiButtonType result, InputType type, void* context) {
    furi_assert(context);
    AmiToolApp* app = context;
    if((result == GuiButtonTypeCenter) && (type == InputTypeShort)) {
        view_dispatcher_send_custom_event(app->view_dispatcher, AmiToolEventInfoShowActions);
    }
}

static void ami_tool_info_show_widget_text(AmiToolApp* app, const char* text) {
    furi_assert(app);
    widget_reset(app->info_widget);
    ami_tool_ui_info(app, "Amiibo", NULL);
    widget_add_text_scroll_element(app->info_widget, 2, 14, 124, 31, text);
    widget_add_button_element(
        app->info_widget, GuiButtonTypeCenter, "Actions", ami_tool_info_widget_callback, app);
    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewInfo);
    app->usage_info_visible = false;
}

void ami_tool_info_show_page(AmiToolApp* app, const char* id_hex, bool from_read) {
    furi_assert(app);

    bool same_id = false;
    if(id_hex && id_hex[0] != '\0' && app->info_last_has_id) {
        same_id = (strncmp(app->info_last_id, id_hex, sizeof(app->info_last_id)) == 0);
    }
    if(!same_id) {
        ami_tool_usage_clear(app);
    }

    app->info_last_from_read = from_read;
    if(id_hex && id_hex[0] != '\0') {
        strncpy(app->info_last_id, id_hex, sizeof(app->info_last_id) - 1);
        app->info_last_id[sizeof(app->info_last_id) - 1] = '\0';
        app->info_last_has_id = true;
    } else {
        app->info_last_id[0] = '\0';
        app->info_last_has_id = false;
    }

    if(!app->tag_data || !app->tag_data_valid) {
        ami_tool_ui_message(
            app, "Amiibo", "Nothing loaded\nRead a tag or generate an Amiibo first.");
        app->usage_info_visible = false;
        return;
    }

    app->info_actions_visible = false;
    app->info_action_message_visible = false;
    ami_tool_info_stop_emulation(app);

    FuriString* entry = furi_string_alloc();
    bool asset_error = false;
    bool found = ami_tool_info_lookup_entry(
        app, APP_ASSETS_PATH("amiibo.dat"), id_hex, entry, &asset_error);

    if(found) {
        ami_tool_info_format_entry(app, id_hex, furi_string_get_cstr(entry));
        ami_tool_info_show_widget_text(app, furi_string_get_cstr(app->text_buffer));
    } else {
        furi_string_reset(app->text_buffer);
        if(from_read) {
            furi_string_cat(app->text_buffer, "Valid NTAG215 detected.\n");
            if(id_hex && id_hex[0] != '\0') {
                furi_string_cat_printf(app->text_buffer, "ID: %s\n", id_hex);
            }
            if(asset_error) {
                furi_string_cat(
                    app->text_buffer,
                    "\nUnable to open amiibo.dat.\nInstall or update the assets.");
            } else {
                furi_string_cat(
                    app->text_buffer,
                    "\nNo matching entry found.\nTag is unlikely to be an official Amiibo.");
            }
        } else {
            if(asset_error) {
                furi_string_cat(
                    app->text_buffer, "Unable to open amiibo.dat.\nInstall or update the assets.");
            } else if(id_hex && id_hex[0] != '\0') {
                furi_string_cat_printf(
                    app->text_buffer, "Selected Amiibo ID:\n%s\nNo matching entry found.", id_hex);
            } else {
                furi_string_cat(
                    app->text_buffer, "No Amiibo ID provided.\nUnable to display details.");
            }
        }
        ami_tool_info_append_uid(app, app->text_buffer);
        ami_tool_info_show_widget_text(app, furi_string_get_cstr(app->text_buffer));
    }

    furi_string_free(entry);
}

void ami_tool_info_refresh_current_page(AmiToolApp* app) {
    if(!app) return;
    const char* id_arg = app->info_last_has_id ? app->info_last_id : NULL;
    ami_tool_info_show_page(app, id_arg, app->info_last_from_read);
}

bool ami_tool_info_change_uid(AmiToolApp* app) {
    furi_assert(app);

    if(!ami_tool_info_rebuild_dump_for_uid(app, NULL, 0)) {
        return false;
    }

    const char* id_arg = app->info_last_has_id ? app->info_last_id : NULL;
    ami_tool_info_show_page(app, id_arg, app->info_last_from_read);
    ami_tool_blink(app, true);

    return true;
}

bool ami_tool_info_write_to_tag(AmiToolApp* app) {
    furi_assert(app);

    if(!app->tag_data || !app->tag_data_valid || !app->nfc) {
        return false;
    }
    if(app->write_in_progress) {
        return false;
    }

    ami_tool_info_stop_emulation(app);

    app->write_pages_done = 0;
    ami_tool_ui_status(
        app,
        "Write to Tag",
        "Place the tag",
        "Hold a blank NTAG215 to the back of the Flipper",
        "Back: cancel");

    app->info_actions_visible = false;
    app->info_action_message_visible = false;
    app->usage_info_visible = false;
    app->write_cancel_requested = false;
    app->write_waiting_for_tag = true;
    app->write_in_progress = true;
    app->write_result_message[0] = '\0';

    app->write_thread = furi_thread_alloc_ex(
        "AmiToolWrite", AMI_TOOL_WRITE_THREAD_STACK_SIZE, ami_tool_write_worker, app);
    if(!app->write_thread) {
        app->write_in_progress = false;
        app->write_waiting_for_tag = false;
        return false;
    }

    furi_thread_start(app->write_thread);
    return true;
}

/* Writes the loaded dump as an NFC app file at path. */
static bool ami_tool_info_write_nfc_file(AmiToolApp* app, const char* path) {
    if(!app->tag_data || !app->tag_data_valid || !path) {
        return false;
    }

    NfcDevice* device = nfc_device_alloc();
    bool success = false;
    if(device) {
        amiibo_configure_rf_interface(app->tag_data);
        nfc_device_set_data(device, NfcProtocolMfUltralight, (const NfcDeviceData*)app->tag_data);
        success = nfc_device_save(device, path);
        nfc_device_free(device);
    }

    return success;
}

/* Saves the loaded dump to the NFC folder as <ID>-<UID>.nfc */
static bool ami_tool_info_save_nfc_file(AmiToolApp* app, FuriString* out_path) {
    if(!app->tag_data || !app->tag_data_valid || !app->last_uid_valid) {
        return false;
    }

    char id_hex[17] = {0};
    if(app->info_last_has_id) {
        snprintf(id_hex, sizeof(id_hex), "%s", app->info_last_id);
        for(char* ch = id_hex; *ch; ch++) {
            *ch = (char)toupper((unsigned char)*ch);
        }
    } else if(!ami_tool_extract_amiibo_id(app->tag_data, id_hex, sizeof(id_hex))) {
        snprintf(id_hex, sizeof(id_hex), "AMIIBO");
    }

    if(!storage_simply_mkdir(app->storage, AMI_TOOL_NFC_FOLDER) &&
       !storage_common_exists(app->storage, AMI_TOOL_NFC_FOLDER)) {
        return false;
    }

    furi_string_printf(out_path, "%s/%s-", AMI_TOOL_NFC_FOLDER, id_hex);
    for(size_t i = 0; i < app->last_uid_len; i++) {
        furi_string_cat_printf(out_path, "%02X", app->last_uid[i]);
    }
    furi_string_cat_str(out_path, AMI_TOOL_NFC_EXTENSION);

    return ami_tool_info_write_nfc_file(app, furi_string_get_cstr(out_path));
}

bool ami_tool_info_save_to_storage(AmiToolApp* app) {
    furi_assert(app);

    FuriString* path = furi_string_alloc();
    bool success = ami_tool_info_save_nfc_file(app, path);

    if(success) {
        const char* saved_path = furi_string_get_cstr(path);
        const char* file_name = strrchr(saved_path, '/');
        if(file_name && file_name[1] != '\0') {
            file_name++;
        } else {
            file_name = saved_path;
        }
        char message[128];
        snprintf(message, sizeof(message), "Saved\n%s", file_name);
        ami_tool_info_show_action_message(app, message);
    }

    furi_string_free(path);
    ami_tool_blink(app, success);
    return success;
}

void ami_tool_info_toggle_pin(AmiToolApp* app) {
    furi_assert(app);

    const char* id_hex = app->info_last_has_id ? app->info_last_id : NULL;
    FuriString* path = furi_string_alloc();
    AmiToolPinResult result = ami_tool_pins_toggle(app, id_hex, path);
    ami_tool_blink(app, result == AmiToolPinResultPinned || result == AmiToolPinResultUnpinned);

    char message[128];
    switch(result) {
    case AmiToolPinResultPinned: {
        FuriString* name = furi_string_alloc();
        if(!ami_tool_info_get_name_for_id(app, id_hex, name) || furi_string_empty(name)) {
            furi_string_set_str(name, "Amiibo");
        }

        /* Save the dump under the amiibo's name so Archive > Favorites lists it readably. */
        bool favorited =
            ami_tool_pins_build_favorite_path(app, id_hex, furi_string_get_cstr(name), path) &&
            /* Clear anything left under this name, including a stale shadow file */
            ami_tool_pins_delete_pinned_file(app, furi_string_get_cstr(path)) &&
            ami_tool_info_write_nfc_file(app, furi_string_get_cstr(path)) &&
            ami_tool_pins_add_favorite(app, furi_string_get_cstr(path)) &&
            ami_tool_pins_set_favorite_path(app, id_hex, furi_string_get_cstr(path));

        if(favorited) {
            snprintf(
                message,
                sizeof(message),
                "Pinned\n%s is in Archive Favorites and Pinned Amiibo.",
                furi_string_get_cstr(name));
        } else {
            snprintf(
                message,
                sizeof(message),
                "Partly pinned\n%s is not in Archive Favorites. Check the SD card.",
                furi_string_get_cstr(name));
        }
        furi_string_free(name);
        break;
    }
    case AmiToolPinResultUnpinned: {
        const char* removed = furi_string_empty(path) ? NULL : furi_string_get_cstr(path);
        bool cleaned = ami_tool_pins_remove_favorites(app, id_hex, removed) &&
                       ami_tool_pins_delete_pinned_file(app, removed);
        if(cleaned) {
            snprintf(
                message, sizeof(message), "Unpinned\nRemoved from Pinned Amiibo and Favorites.");
        } else {
            snprintf(
                message,
                sizeof(message),
                "Partly unpinned\nFavorites not updated. Check the SD card.");
        }
        break;
    }
    case AmiToolPinResultFull:
        snprintf(
            message,
            sizeof(message),
            "Pinned list full\nThe limit is %u. Unpin one first.",
            (unsigned int)AMI_TOOL_PINS_MAX);
        break;
    case AmiToolPinResultInvalidId:
        snprintf(message, sizeof(message), "Cannot pin\nThis tag has no Amiibo ID.");
        break;
    case AmiToolPinResultError:
    default:
        snprintf(message, sizeof(message), "Pin failed\nCheck the SD card.");
        break;
    }

    furi_string_free(path);
    ami_tool_info_show_action_message(app, message);
}

/* Each item's index is the event it raises */
static void ami_tool_info_actions_submenu_callback(void* context, uint32_t index) {
    AmiToolApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, index);
}

static void
    ami_tool_info_add_action(AmiToolApp* app, const char* label, AmiToolCustomEvent event) {
    submenu_add_item(app->submenu, label, event, ami_tool_info_actions_submenu_callback, app);
}

void ami_tool_info_show_actions_menu(AmiToolApp* app) {
    furi_assert(app);
    ami_tool_ui_menu(app, "Actions", NULL);
    ami_tool_info_add_action(app, "Emulate", AmiToolEventInfoActionEmulate);
    ami_tool_info_add_action(app, "Usage Info", AmiToolEventInfoActionUsage);
    ami_tool_info_add_action(app, "Change UID", AmiToolEventInfoActionChangeUid);
    ami_tool_info_add_action(app, "Write to Tag", AmiToolEventInfoActionWriteTag);
    ami_tool_info_add_action(app, "Save to Storage", AmiToolEventInfoActionSaveToStorage);

    char pin_id[AMI_TOOL_PIN_ID_LEN + 1];
    if(app->info_last_has_id &&
       ami_tool_pins_normalize_id(app->info_last_id, pin_id, sizeof(pin_id))) {
        ami_tool_info_add_action(
            app,
            ami_tool_pins_is_pinned(app, pin_id) ? "Unpin" : "Pin",
            AmiToolEventInfoActionTogglePin);
    }
    if(app->saved_info_visible) {
        ami_tool_info_add_action(app, "Delete File", AmiToolEventInfoActionDelete);
    }

    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewMenu);
    app->info_actions_visible = true;
    app->info_action_message_visible = false;
    app->usage_info_visible = false;
}

void ami_tool_info_show_action_message(AmiToolApp* app, const char* message) {
    furi_assert(app);
    ami_tool_ui_message(
        app,
        "Amiibo",
        (message && message[0] != '\0') ? message :
                                          "Not available\nThis action is not ready yet.");
    app->info_action_message_visible = true;
    app->info_actions_visible = false;
    app->info_emulation_active = false;
    app->usage_info_visible = false;
}

static bool
    ami_tool_info_write_password_pages(AmiToolApp* app, const MfUltralightAuthPassword* password) {
    if(!app || !app->tag_data || !password) {
        return false;
    }
    if(app->tag_data->pages_total < 2) {
        return false;
    }
    size_t password_page = app->tag_data->pages_total - 2;
    size_t pack_page = app->tag_data->pages_total - 1;
    memcpy(app->tag_data->page[password_page].data, password->data, sizeof(password->data));
    uint8_t* pack = app->tag_data->page[pack_page].data;
    if(app->tag_pack_valid) {
        memcpy(pack, app->tag_pack, sizeof(app->tag_pack));
    } else {
        pack[0] = 0x80;
        pack[1] = 0x80;
        pack[2] = 0x00;
        pack[3] = 0x00;
    }
    memcpy(app->tag_pack, pack, sizeof(app->tag_pack));
    app->tag_pack_valid = true;
    return true;
}

static NfcCommand amiibo_emulation_cb(NfcGenericEvent event, void* context) {
    AmiToolApp* app = context;
    const MfUltralightListenerEvent* mfu_event = event.event_data;
    /* Only count here: the NFC thread has to answer the reader in time */
    if(event.protocol == NfcProtocolMfUltralight && mfu_event &&
       mfu_event->type == MfUltralightListenerEventTypeAuth) {
        app->emulation_auth_count++;
    }
    return NfcCommandContinue; // keep the listener alive
}

/* Shows what is being emulated, as "Name" over "Series" */
void ami_tool_info_show_emulating(AmiToolApp* app) {
    char id_hex[17] = {0};
    FuriString* name = furi_string_alloc();
    if(ami_tool_extract_amiibo_id(app->tag_data, id_hex, sizeof(id_hex)) &&
       (!ami_tool_info_get_name_for_id(app, id_hex, name) || furi_string_empty(name))) {
        furi_string_set(name, id_hex);
    }

    const char* series = NULL;
    size_t separator = furi_string_search_str(name, " - ");
    if(separator != FURI_STRING_FAILURE) {
        series = furi_string_get_cstr(name) + separator + 3;
    }
    char heading[40];
    snprintf(
        heading,
        sizeof(heading),
        "%.*s",
        (int)(series ? separator : furi_string_size(name)),
        furi_string_get_cstr(name));

    ami_tool_ui_status(app, "Emulating", heading, series, "Hold back to the reader");
    furi_string_free(name);
}

bool ami_tool_info_start_emulation(AmiToolApp* app) {
    furi_assert(app);
    if(!app->tag_data || !app->tag_data_valid || !app->nfc) {
        return false;
    }

    amiibo_configure_rf_interface(app->tag_data);

    MfUltralightAuthPassword password = {0};
    if(app->tag_password_valid) {
        password = app->tag_password;
    } else if(
        app->last_uid_valid &&
        ami_tool_compute_password_from_uid(app->last_uid, app->last_uid_len, &password)) {
        /* password derived successfully */
    } else {
        return false;
    }

    if(!ami_tool_info_write_password_pages(app, &password)) {
        return false;
    }

    ami_tool_info_stop_emulation(app);
    app->emulation_listener =
        nfc_listener_alloc(app->nfc, NfcProtocolMfUltralight, (const NfcDeviceData*)app->tag_data);
    if(!app->emulation_listener) {
        return false;
    }
    ami_tool_emulation_monitor_reset(app);
    nfc_listener_start(app->emulation_listener, amiibo_emulation_cb, app);

    ami_tool_info_show_emulating(app);

    app->tag_password = password;
    app->tag_password_valid = true;
    app->info_emulation_active = true;
    app->info_actions_visible = false;
    app->info_action_message_visible = false;
    app->usage_info_visible = false;

    return true;
}

void ami_tool_info_stop_emulation(AmiToolApp* app) {
    if(!app) {
        return;
    }
    /* The guard writes into the listener data, so it has to stop first */
    ami_tool_amiibo_link_stop_guard(app);
    if(app->emulation_listener) {
        nfc_listener_stop(app->emulation_listener);
        nfc_listener_free(app->emulation_listener);
        app->emulation_listener = NULL;
    }
    app->info_emulation_active = false;
}

void ami_tool_info_handle_write_event(AmiToolApp* app, AmiToolCustomEvent event) {
    if(!app) {
        return;
    }

    if(event != AmiToolEventInfoWriteStarted && app->write_thread) {
        furi_thread_join(app->write_thread);
        furi_thread_free(app->write_thread);
        app->write_thread = NULL;
    }

    switch(event) {
    case AmiToolEventInfoWriteStarted:
        app->write_waiting_for_tag = false;
        ami_tool_ui_status(app, "Write to Tag", "Writing...", "Keep the tag still", NULL);
        break;
    case AmiToolEventInfoWriteSuccess: {
        ami_tool_notify(app, true);
        app->write_in_progress = false;
        app->write_waiting_for_tag = false;
        app->write_cancel_requested = false;
        ami_tool_info_show_action_message(app, "Tag written\nYou can remove it now.");
        break;
    }
    case AmiToolEventInfoWriteFailed:
        ami_tool_notify(app, false);
        __attribute__((fallthrough));
    case AmiToolEventInfoWriteCancelled: {
        app->write_in_progress = false;
        app->write_waiting_for_tag = false;
        app->write_cancel_requested = false;
        if(event == AmiToolEventInfoWriteCancelled) {
            ami_tool_info_show_action_message(app, "Write cancelled\nNothing was changed.");
        } else {
            furi_string_printf(
                app->text_buffer,
                "Write failed\n%s",
                app->write_result_message[0] ? app->write_result_message : "Unable to write tag.");
            ami_tool_info_show_action_message(app, furi_string_get_cstr(app->text_buffer));
        }
        break;
    }
    default:
        break;
    }
}

bool ami_tool_info_request_write_cancel(AmiToolApp* app) {
    if(!app || !app->write_in_progress || !app->write_waiting_for_tag ||
       app->write_cancel_requested) {
        return false;
    }

    app->write_cancel_requested = true;
    ami_tool_ui_status(app, "Write to Tag", "Cancelling...", "Please wait", NULL);
    furi_hal_nfc_abort();
    return true;
}

void ami_tool_info_abort_write(AmiToolApp* app) {
    if(!app || !app->write_in_progress) {
        return;
    }

    if(app->write_waiting_for_tag && !app->write_cancel_requested) {
        app->write_cancel_requested = true;
        furi_hal_nfc_abort();
    }

    if(app->write_thread) {
        furi_thread_join(app->write_thread);
        furi_thread_free(app->write_thread);
        app->write_thread = NULL;
    }

    app->write_in_progress = false;
    app->write_waiting_for_tag = false;
    app->write_cancel_requested = false;
}

/* Actions offered on the Amiibo info screen, shared by every scene that shows it */
bool ami_tool_info_handle_action_event(AmiToolApp* app, uint32_t event) {
    switch(event) {
    case AmiToolEventInfoWriteStarted:
    case AmiToolEventInfoWriteSuccess:
    case AmiToolEventInfoWriteFailed:
    case AmiToolEventInfoWriteCancelled:
        ami_tool_info_handle_write_event(app, event);
        return true;
    case AmiToolEventInfoShowActions:
        ami_tool_info_show_actions_menu(app);
        return true;
    case AmiToolEventInfoActionEmulate:
        if(!ami_tool_info_start_emulation(app)) {
            ami_tool_info_show_action_message(app, "Emulation failed\nNo Amiibo data is loaded.");
        }
        return true;
    case AmiToolEventInfoActionUsage:
        ami_tool_info_show_usage(app);
        return true;
    case AmiToolEventInfoActionChangeUid:
        if(!ami_tool_info_change_uid(app)) {
            ami_tool_info_show_action_message(
                app, "UID not changed\nInstall key_retail.bin and try again.");
        }
        return true;
    case AmiToolEventInfoActionWriteTag:
        if(!ami_tool_info_write_to_tag(app)) {
            ami_tool_info_show_action_message(
                app, "Cannot write\nUse a blank NTAG215 and install key_retail.bin.");
        }
        return true;
    case AmiToolEventInfoActionSaveToStorage:
        if(!ami_tool_info_save_to_storage(app)) {
            ami_tool_info_show_action_message(app, "Save failed\nCheck the SD card.");
        }
        return true;
    case AmiToolEventInfoActionTogglePin:
        ami_tool_info_toggle_pin(app);
        return true;
    case AmiToolEventUsagePrevPage:
        ami_tool_info_navigate_usage(app, -1);
        return true;
    case AmiToolEventUsageNextPage:
        ami_tool_info_navigate_usage(app, 1);
        return true;
    default:
        return false;
    }
}

/* Returns true if Back was used up by a write, emulation or an info sub-screen */
bool ami_tool_info_handle_back(AmiToolApp* app) {
    if(app->write_in_progress) {
        if(app->write_waiting_for_tag) {
            ami_tool_info_request_write_cancel(app);
        }
        return true;
    }
    if(app->info_emulation_active) {
        ami_tool_info_stop_emulation(app);
        ami_tool_info_show_actions_menu(app);
        return true;
    }
    if(app->usage_info_visible) {
        app->usage_info_visible = false;
        ami_tool_info_show_actions_menu(app);
        return true;
    }
    if(app->info_action_message_visible) {
        ami_tool_info_show_actions_menu(app);
        return true;
    }
    if(app->info_actions_visible) {
        app->info_actions_visible = false;
        ami_tool_info_refresh_current_page(app);
        return true;
    }
    return false;
}
