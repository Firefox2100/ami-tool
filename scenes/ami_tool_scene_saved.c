#include "ami_tool_i.h"
#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <nfc/nfc_device.h>

#define AMI_TOOL_SAVED_MENU_INDEX_PREV_PAGE UINT32_C(0xFFFFFFFC)
#define AMI_TOOL_SAVED_MENU_INDEX_NEXT_PAGE UINT32_C(0xFFFFFFFB)

static void ami_tool_scene_saved_submenu_callback(void* context, uint32_t index);

static void ami_tool_scene_saved_show_message(AmiToolApp* app, const char* message) {
    furi_assert(app);
    furi_string_set(app->text_box_store, message);
    text_box_reset(app->text_box);
    text_box_set_text(app->text_box, furi_string_get_cstr(app->text_box_store));
    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewTextBox);
    app->saved_info_visible = false;
}

typedef struct {
    const AmiToolSavedEntry* entries;
    FuriString** names;
    size_t count;
    size_t last_rank;
} AmiToolSavedNamesContext;

static bool ami_tool_scene_saved_names_callback(void* context, size_t index, FuriString* line) {
    AmiToolSavedNamesContext* ctx = context;
    const char* raw = furi_string_get_cstr(line);
    const char* colon = strrchr(raw, ':');
    if(colon) {
        for(size_t i = 0; i < ctx->count; i++) {
            if(ctx->entries[i].rank == index) {
                furi_string_set_strn(ctx->names[i], raw, (size_t)(colon - raw));
            }
        }
    }
    return index < ctx->last_rank;
}

/*
 * "Name" for files this app saved, with the end of the UID if the same amiibo
 * is listed twice. Renamed files also show the name the user gave them.
 */
static void ami_tool_scene_saved_format_label(
    const AmiToolSavedIndex* index,
    size_t position,
    FuriString* name,
    FuriString* label) {
    const AmiToolSavedEntry* entry = &index->entries[position];
    int stem_length = (int)(strlen(entry->file) - strlen(".nfc"));

    if(furi_string_empty(name)) {
        furi_string_printf(label, "%.*s", stem_length, entry->file);
    } else if(ami_tool_saved_is_generated_name(entry->file)) {
        bool repeated =
            (position > 0 && index->entries[position - 1].rank == entry->rank) ||
            (position + 1 < index->count && index->entries[position + 1].rank == entry->rank);
        furi_string_set(label, name);
        if(repeated && stem_length > 4) {
            furi_string_cat_printf(label, " #%.4s", entry->file + stem_length - 4);
        }
    } else if(
        (int)furi_string_size(name) == stem_length &&
        strncasecmp(furi_string_get_cstr(name), entry->file, stem_length) == 0) {
        furi_string_set(label, name);
    } else {
        furi_string_printf(
            label, "%s (%.*s)", furi_string_get_cstr(name), stem_length, entry->file);
    }
}

static void ami_tool_scene_saved_show_menu(AmiToolApp* app) {
    AmiToolSavedIndex* index = app->saved_index;
    app->saved_info_visible = false;
    app->saved_confirm_visible = false;
    app->info_actions_visible = false;
    app->info_action_message_visible = false;

    if(!index || index->count == 0) {
        ami_tool_scene_saved_show_message(
            app, "No saved Amiibo files found.\nUse Save to Storage first.");
        return;
    }

    const size_t page_size = AMI_TOOL_SAVED_MAX_PAGE_ITEMS;
    if(app->saved_page_offset >= index->count) {
        app->saved_page_offset = ((index->count - 1) / page_size) * page_size;
    }
    size_t start = app->saved_page_offset;
    size_t count = index->count - start;
    if(count > page_size) count = page_size;

    /* Names are only needed while the menu is filled; the submenu copies them */
    FuriString* names[AMI_TOOL_SAVED_MAX_PAGE_ITEMS];
    AmiToolSavedNamesContext context = {
        .entries = &index->entries[start],
        .names = names,
        .count = count,
        .last_rank = 0,
    };
    for(size_t i = 0; i < count; i++) {
        names[i] = furi_string_alloc();
        uint16_t rank = index->entries[start + i].rank;
        if(rank != UINT16_MAX && rank > context.last_rank) context.last_rank = rank;
    }
    ami_tool_iterate_lines(
        app->storage,
        APP_ASSETS_PATH("amiibo_name.dat"),
        true,
        ami_tool_scene_saved_names_callback,
        &context);

    submenu_reset(app->submenu);
    FuriString* label = furi_string_alloc_printf(
        "Saved Amiibo (%u/%u%s)",
        (unsigned int)(start / page_size + 1),
        (unsigned int)((index->count + page_size - 1) / page_size),
        index->truncated ? "+" : "");
    submenu_set_header(app->submenu, furi_string_get_cstr(label));

    if(start > 0) {
        submenu_add_item(
            app->submenu,
            "< Previous Page",
            AMI_TOOL_SAVED_MENU_INDEX_PREV_PAGE,
            ami_tool_scene_saved_submenu_callback,
            app);
    }

    for(size_t i = 0; i < count; i++) {
        ami_tool_scene_saved_format_label(index, start + i, names[i], label);
        submenu_add_item(
            app->submenu,
            furi_string_get_cstr(label),
            start + i,
            ami_tool_scene_saved_submenu_callback,
            app);
        furi_string_free(names[i]);
    }

    if(start + count < index->count) {
        submenu_add_item(
            app->submenu,
            "Next Page >",
            AMI_TOOL_SAVED_MENU_INDEX_NEXT_PAGE,
            ami_tool_scene_saved_submenu_callback,
            app);
    }

    furi_string_free(label);
    if(app->saved_selected >= start && app->saved_selected < start + count) {
        submenu_set_selected_item(app->submenu, app->saved_selected);
    } else {
        submenu_set_selected_item(app->submenu, start);
    }
    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewMenu);
}

/* Rescans the NFC folder and shows the list */
static void ami_tool_scene_saved_refresh(AmiToolApp* app) {
    ami_tool_scene_saved_show_message(app, "Loading saved Amiibo...");
    ami_tool_saved_index_free(app->saved_index);
    app->saved_index = ami_tool_saved_index_build(app);
    app->saved_index_stale = false;

    if(!app->saved_index) {
        ami_tool_scene_saved_show_message(
            app,
            storage_dir_exists(app->storage, AMI_TOOL_NFC_FOLDER) ?
                "Unable to open saved Amiibo folder.\nCheck storage and try again." :
                "No saved Amiibo folder found.\nUse Save to Storage to create files.");
    } else {
        ami_tool_scene_saved_show_menu(app);
    }
}

/* Left and Right move a page at a time, wrapping around at either end */
static void ami_tool_scene_saved_change_page(AmiToolApp* app, int direction) {
    if(!app->saved_index) return;

    const size_t page_size = AMI_TOOL_SAVED_MAX_PAGE_ITEMS;
    size_t pages = (app->saved_index->count + page_size - 1) / page_size;
    if(pages < 2) return;

    size_t page = app->saved_page_offset / page_size;
    page = (direction > 0) ? (page + 1) % pages : (page + pages - 1) % pages;
    app->saved_page_offset = page * page_size;
    app->saved_selected = app->saved_page_offset;
    ami_tool_scene_saved_show_menu(app);
}

static void
    ami_tool_scene_saved_confirm_callback(GuiButtonType result, InputType type, void* context) {
    AmiToolApp* app = context;
    if(type != InputTypeShort) return;
    view_dispatcher_send_custom_event(
        app->view_dispatcher,
        (result == GuiButtonTypeRight) ? AmiToolEventDeleteConfirm : AmiToolEventDeleteCancel);
}

static void ami_tool_scene_saved_show_confirm(AmiToolApp* app) {
    if(!app->saved_index || app->saved_selected >= app->saved_index->count) return;

    furi_string_printf(
        app->text_box_store,
        "Delete this file?\n%s",
        app->saved_index->entries[app->saved_selected].file);

    widget_reset(app->info_widget);
    widget_add_text_scroll_element(
        app->info_widget, 2, 0, 124, 50, furi_string_get_cstr(app->text_box_store));
    widget_add_button_element(
        app->info_widget,
        GuiButtonTypeLeft,
        "Cancel",
        ami_tool_scene_saved_confirm_callback,
        app);
    widget_add_button_element(
        app->info_widget,
        GuiButtonTypeRight,
        "Delete",
        ami_tool_scene_saved_confirm_callback,
        app);

    app->saved_confirm_visible = true;
    app->info_actions_visible = false;
    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewInfo);
}

static void ami_tool_scene_saved_delete(AmiToolApp* app) {
    app->saved_confirm_visible = false;
    bool deleted = ami_tool_saved_index_delete(app, app->saved_index, app->saved_selected);
    ami_tool_blink(app, deleted);
    if(deleted) {
        ami_tool_scene_saved_show_menu(app);
    } else {
        ami_tool_info_show_action_message(app, "Unable to delete the file.\nCheck storage access.");
    }
}

static bool ami_tool_scene_saved_load_entry(AmiToolApp* app, size_t position) {
    if(!app->saved_index || position >= app->saved_index->count) {
        return false;
    }
    const AmiToolSavedEntry* entry = &app->saved_index->entries[position];
    app->saved_selected = position;

    bool success = false;
    NfcDevice* device = nfc_device_alloc();
    FuriString* path = furi_string_alloc_printf("%s/%s", AMI_TOOL_NFC_FOLDER, entry->file);

    do {
        if(!nfc_device_load(device, furi_string_get_cstr(path))) {
            break;
        }
        const MfUltralightData* data =
            (const MfUltralightData*)nfc_device_get_data(device, NfcProtocolMfUltralight);
        if(!data || !app->tag_data) {
            break;
        }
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

        size_t uid_len = 0;
        const uint8_t* uid = mf_ultralight_get_uid(app->tag_data, &uid_len);
        if(uid && uid_len > 0) {
            ami_tool_store_uid(app, uid, uid_len);
            if(ami_tool_compute_password_from_uid(uid, uid_len, &app->tag_password)) {
                app->tag_password_valid = true;
            } else {
                app->tag_password_valid = false;
                memset(&app->tag_password, 0, sizeof(app->tag_password));
            }
        } else {
            app->tag_password_valid = false;
            memset(&app->tag_password, 0, sizeof(app->tag_password));
        }

        ami_tool_restore_hidden_pages(app);
        amiibo_configure_rf_interface(app->tag_data);
        char id_hex[AMI_TOOL_PIN_ID_LEN + 1];
        snprintf(
            id_hex,
            sizeof(id_hex),
            "%08lX%08lX",
            (unsigned long)(entry->id >> 32),
            (unsigned long)entry->id);
        ami_tool_info_show_page(app, id_hex, false);
        app->saved_info_visible = true;
        success = true;
    } while(false);

    furi_string_free(path);
    nfc_device_free(device);
    ami_tool_blink(app, success);
    return success;
}

static void ami_tool_scene_saved_submenu_callback(void* context, uint32_t index) {
    AmiToolApp* app = context;

    if(index == AMI_TOOL_SAVED_MENU_INDEX_PREV_PAGE) {
        ami_tool_scene_saved_change_page(app, -1);
    } else if(index == AMI_TOOL_SAVED_MENU_INDEX_NEXT_PAGE) {
        ami_tool_scene_saved_change_page(app, 1);
    } else if(!ami_tool_scene_saved_load_entry(app, index)) {
        ami_tool_scene_saved_show_message(
            app, "Unable to load Amiibo file.\nCheck the NFC file and try again.");
    }
}

void ami_tool_scene_saved_on_enter(void* context) {
    AmiToolApp* app = context;
    app->saved_page_offset = 0;
    app->saved_selected = 0;
    app->saved_info_visible = false;
    app->saved_confirm_visible = false;
    ami_tool_scene_saved_refresh(app);
}

bool ami_tool_scene_saved_on_event(void* context, SceneManagerEvent event) {
    AmiToolApp* app = context;

    if(event.type == SceneManagerEventTypeCustom) {
        switch(event.event) {
        case AmiToolEventInfoWriteStarted:
        case AmiToolEventInfoWriteSuccess:
        case AmiToolEventInfoWriteFailed:
        case AmiToolEventInfoWriteCancelled:
            ami_tool_info_handle_write_event(app, event.event);
            return true;
        case AmiToolEventInfoShowActions:
            ami_tool_info_show_actions_menu(app);
            return true;
        case AmiToolEventInfoActionEmulate:
            if(!ami_tool_info_start_emulation(app)) {
                ami_tool_info_show_action_message(
                    app, "Unable to start emulation.\nLoad a saved Amiibo first.");
            }
            return true;
        case AmiToolEventInfoActionUsage:
            ami_tool_info_show_usage(app);
            return true;
        case AmiToolEventInfoActionChangeUid:
            if(!ami_tool_info_change_uid(app)) {
                ami_tool_info_show_action_message(
                    app, "Unable to change UID.\nInstall key_retail.bin and try again.");
            }
            return true;
        case AmiToolEventInfoActionWriteTag:
            if(!ami_tool_info_write_to_tag(app)) {
                ami_tool_info_show_action_message(
                    app,
                    "Unable to write tag.\nUse a blank NTAG215 and make\nsure key_retail.bin is installed.");
            }
            return true;
        case AmiToolEventPageLeft:
        case AmiToolEventPageRight:
            /* The same menu view also shows the actions menu, which has no pages */
            if(!app->saved_info_visible) {
                ami_tool_scene_saved_change_page(
                    app, event.event == AmiToolEventPageRight ? 1 : -1);
            }
            return true;
        case AmiToolEventInfoActionDelete:
            ami_tool_scene_saved_show_confirm(app);
            return true;
        case AmiToolEventDeleteConfirm:
            ami_tool_scene_saved_delete(app);
            return true;
        case AmiToolEventDeleteCancel:
            app->saved_confirm_visible = false;
            ami_tool_info_show_actions_menu(app);
            return true;
        case AmiToolEventInfoActionSaveToStorage:
            app->saved_index_stale = true;
            if(!ami_tool_info_save_to_storage(app)) {
                ami_tool_info_show_action_message(
                    app,
                    "Unable to save Amiibo.\nLoad one first and check storage access.");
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
            break;
        }
    } else if(event.type == SceneManagerEventTypeBack) {
        if(app->write_in_progress) {
            if(app->write_waiting_for_tag) {
                ami_tool_info_request_write_cancel(app);
            }
            return true;
        }
        if(app->saved_confirm_visible) {
            app->saved_confirm_visible = false;
            ami_tool_info_show_actions_menu(app);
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
        if(app->saved_info_visible) {
            if(app->saved_index_stale) {
                ami_tool_scene_saved_refresh(app);
            } else {
                ami_tool_scene_saved_show_menu(app);
            }
            return true;
        }
        return false;
    }

    return false;
}

void ami_tool_scene_saved_on_exit(void* context) {
    AmiToolApp* app = context;
    ami_tool_info_stop_emulation(app);
    ami_tool_info_abort_write(app);
    app->info_actions_visible = false;
    app->info_action_message_visible = false;
    app->saved_info_visible = false;
    app->saved_confirm_visible = false;
    ami_tool_saved_index_free(app->saved_index);
    app->saved_index = NULL;
}
