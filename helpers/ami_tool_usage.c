/*
 * Usage page: the games an amiibo works with, one game per page, read from
 * amiibo_usage.dat.
 */
#include "ami_tool_i.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ami_tool_usage_clear(AmiToolApp* app) {
    if(!app) return;
    if(app->usage_entries) {
        free(app->usage_entries);
        app->usage_entries = NULL;
    }
    if(app->usage_raw_data) {
        free(app->usage_raw_data);
        app->usage_raw_data = NULL;
    }
    app->usage_page_index = 0;
    app->usage_page_count = 0;
    app->usage_info_visible = false;
    app->usage_nav_pending = false;
}

static bool ami_tool_usage_parse_entries(AmiToolApp* app, const char* entry_line) {
    furi_assert(app);
    if(!entry_line || entry_line[0] == '\0') {
        return false;
    }

    const char* data = strchr(entry_line, ':');
    if(!data) {
        return false;
    }
    data++;
    while(*data == ' ') {
        data++;
    }
    if(*data == '\0') {
        return false;
    }

    size_t data_len = strlen(data);
    char* raw = malloc(data_len + 1);
    if(!raw) {
        return false;
    }
    memcpy(raw, data, data_len + 1);
    while(data_len > 0 && (raw[data_len - 1] == '\n' || raw[data_len - 1] == '\r')) {
        raw[data_len - 1] = '\0';
        data_len--;
    }

    AmiToolUsageEntry* entries = NULL;
    size_t capacity = 0;
    size_t count = 0;

    char* cursor = raw;
    while(cursor && *cursor) {
        char* segment = cursor;
        char* pipe = strchr(cursor, '|');
        if(pipe) {
            *pipe = '\0';
            cursor = pipe + 1;
        } else {
            cursor = NULL;
        }

        if(segment[0] == '\0') {
            continue;
        }

        /* platform^game^usage*writable[^usage*writable...]; the platform is not shown */
        char* sep = strchr(segment, '^');
        if(!sep) {
            continue;
        }
        char* game = sep + 1;
        sep = strchr(game, '^');
        if(!sep) {
            continue;
        }
        *sep = '\0';
        char* usage_cursor = sep + 1;
        if(*usage_cursor == '\0') {
            continue;
        }

        while(usage_cursor && *usage_cursor) {
            char* next_usage = strchr(usage_cursor, '^');
            if(next_usage) {
                *next_usage = '\0';
            }

            char* write_flag = strrchr(usage_cursor, '*');
            char* writable_text = NULL;
            if(write_flag) {
                *write_flag = '\0';
                writable_text = write_flag + 1;
            }
            bool writable = writable_text && (writable_text[0] == 'T' || writable_text[0] == 't');

            if(count == capacity) {
                size_t new_capacity = capacity ? capacity * 2 : 8;
                AmiToolUsageEntry* new_entries =
                    realloc(entries, new_capacity * sizeof(AmiToolUsageEntry));
                if(!new_entries) {
                    free(entries);
                    free(raw);
                    return false;
                }
                entries = new_entries;
                capacity = new_capacity;
            }

            AmiToolUsageEntry* entry = &entries[count++];
            entry->game = game;
            entry->usage = usage_cursor[0] ? usage_cursor : NULL;
            entry->writable = writable;

            if(next_usage) {
                usage_cursor = next_usage + 1;
                if(*usage_cursor == '\0') {
                    usage_cursor = NULL;
                }
            } else {
                usage_cursor = NULL;
            }
        }
    }

    if(count == 0) {
        free(entries);
        free(raw);
        return false;
    }

    app->usage_entries = entries;
    app->usage_raw_data = raw;
    app->usage_page_index = 0;
    app->usage_page_count = count;

    return true;
}

static void ami_tool_usage_button_callback(GuiButtonType result, InputType type, void* context) {
    if(type != InputTypeShort) {
        return;
    }
    AmiToolApp* app = context;
    if(!app || app->usage_nav_pending) {
        return;
    }
    app->usage_nav_pending = true;

    AmiToolCustomEvent event = 0;
    if(result == GuiButtonTypeLeft) {
        event = AmiToolEventUsagePrevPage;
    } else if(result == GuiButtonTypeRight) {
        event = AmiToolEventUsageNextPage;
    } else {
        app->usage_nav_pending = false;
        return;
    }

    view_dispatcher_send_custom_event(app->view_dispatcher, event);
}

static void ami_tool_info_show_usage_page(AmiToolApp* app) {
    furi_assert(app);
    widget_reset(app->info_widget);

    if(!app->usage_entries || app->usage_page_count == 0) {
        ami_tool_ui_info(app, "Usage", NULL);
        widget_add_text_scroll_element(
            app->info_widget, 2, 14, 124, 50, "No usage data available for this Amiibo.");
        view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewInfo);
        app->usage_info_visible = true;
        app->info_actions_visible = false;
        app->info_action_message_visible = false;
        app->usage_nav_pending = false;
        return;
    }

    if(app->usage_page_index >= app->usage_page_count) {
        app->usage_page_index = app->usage_page_count - 1;
    }

    AmiToolUsageEntry* entry = &app->usage_entries[app->usage_page_index];
    furi_string_reset(app->text_buffer);
    char tag[24];
    snprintf(
        tag,
        sizeof(tag),
        "%u/%u",
        (unsigned)(app->usage_page_index + 1),
        (unsigned)app->usage_page_count);
    ami_tool_ui_info(app, "Usage", tag);
    furi_string_cat_printf(app->text_buffer, "Game: %s\n", entry->game);
    if(entry->usage) {
        furi_string_cat(app->text_buffer, "Usage: ");
        furi_string_cat(app->text_buffer, entry->usage);
        furi_string_push_back(app->text_buffer, '\n');
    }
    furi_string_cat_printf(app->text_buffer, "Writable: %s\n", entry->writable ? "Yes" : "No");

    widget_add_text_scroll_element(
        app->info_widget, 2, 14, 124, 32, furi_string_get_cstr(app->text_buffer));

    if(app->usage_page_index > 0) {
        widget_add_button_element(
            app->info_widget, GuiButtonTypeLeft, "Prev", ami_tool_usage_button_callback, app);
    }
    if((app->usage_page_index + 1) < app->usage_page_count) {
        widget_add_button_element(
            app->info_widget, GuiButtonTypeRight, "Next", ami_tool_usage_button_callback, app);
    }

    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewInfo);
    app->usage_info_visible = true;
    app->info_actions_visible = false;
    app->info_action_message_visible = false;
    app->usage_nav_pending = false;
}

bool ami_tool_info_show_usage(AmiToolApp* app) {
    furi_assert(app);

    if(!app->info_last_has_id || app->info_last_id[0] == '\0') {
        ami_tool_info_show_action_message(app, "No Amiibo ID\nRead or generate an Amiibo first.");
        return false;
    }

    if(app->usage_entries && app->usage_page_count > 0) {
        ami_tool_info_show_usage_page(app);
        return true;
    }

    ami_tool_usage_clear(app);

    FuriString* entry = furi_string_alloc();
    bool asset_error = false;
    bool found = ami_tool_info_lookup_entry(
        app, APP_ASSETS_PATH("amiibo_usage.dat"), app->info_last_id, entry, &asset_error);
    bool success = false;

    if(found) {
        success = ami_tool_usage_parse_entries(app, furi_string_get_cstr(entry));
        if(success) {
            ami_tool_info_show_usage_page(app);
        }
    }

    if(!success) {
        if(asset_error) {
            ami_tool_info_show_action_message(
                app, "Assets missing\nInstall or update amiibo_usage.dat.");
        } else if(!found) {
            ami_tool_info_show_action_message(
                app, "No usage info\nNothing is listed for this Amiibo.");
        } else {
            ami_tool_info_show_action_message(
                app, "Bad usage data\nInstall or update the assets.");
        }
    }

    furi_string_free(entry);
    return success;
}

void ami_tool_info_navigate_usage(AmiToolApp* app, int32_t delta) {
    if(!app) {
        return;
    }
    if(!app->usage_entries || app->usage_page_count == 0 || delta == 0) {
        app->usage_nav_pending = false;
        return;
    }

    int32_t new_index = (int32_t)app->usage_page_index + delta;
    if(new_index < 0) {
        new_index = 0;
    } else if(new_index >= (int32_t)app->usage_page_count) {
        new_index = (int32_t)app->usage_page_count - 1;
    }

    if(new_index != (int32_t)app->usage_page_index) {
        app->usage_page_index = (size_t)new_index;
        ami_tool_info_show_usage_page(app);
    } else {
        app->usage_nav_pending = false;
    }
}
