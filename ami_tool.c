#include "ami_tool_i.h"
#include "helpers/ami_tool_screen.h"
#include <notification/notification.h>
#include <stdio.h>
#include <string.h>

static void ami_tool_reset_retail_key(AmiToolApp* app) {
    memset(app->retail_key, 0, sizeof(app->retail_key));
    app->retail_key_loaded = false;
}

/*
 * Structure check for key_retail.bin, so that a wrong file of the right size is
 * rejected instead of producing invalid dumps. From PR #3 by savemosca.
 */
static bool ami_tool_is_printable_key_string(const char* value, size_t size) {
    for(size_t i = 0; i < size; i++) {
        if(value[i] == '\0') {
            return true;
        }
        if((unsigned char)value[i] < 0x20U || (unsigned char)value[i] > 0x7EU) {
            return false;
        }
    }
    return false;
}

static bool ami_tool_retail_key_has_valid_structure(const uint8_t* key, size_t key_size) {
    if(key_size != sizeof(DumpedKeys)) {
        return false;
    }

    const DumpedKeys* keys = (const DumpedKeys*)key;
    const DumpedKeySingle* parts[] = {&keys->data, &keys->tag};
    for(size_t i = 0; i < COUNT_OF(parts); i++) {
        if(parts[i]->magicBytesSize != 14U && parts[i]->magicBytesSize != 16U) {
            return false;
        }
        if(!ami_tool_is_printable_key_string(parts[i]->typeString, sizeof(parts[i]->typeString))) {
            return false;
        }
    }
    return true;
}

/* Forward declarations of callbacks */
static bool ami_tool_custom_event_callback(void* context, uint32_t event);
static void ami_tool_screen_ok_callback(uint32_t event, void* context);
static bool ami_tool_back_event_callback(void* context);
static void ami_tool_tick_event_callback(void* context);

/* Allocate and initialize app */
AmiToolApp* ami_tool_alloc(void) {
    AmiToolApp* app = malloc(sizeof(AmiToolApp));

    /* Scene manager */
    app->scene_manager = scene_manager_alloc(&ami_tool_scene_handlers, app);

    /* View dispatcher */
    app->view_dispatcher = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_custom_event_callback(
        app->view_dispatcher, ami_tool_custom_event_callback);
    view_dispatcher_set_navigation_event_callback(
        app->view_dispatcher, ami_tool_back_event_callback);
    view_dispatcher_set_tick_event_callback(
        app->view_dispatcher, ami_tool_tick_event_callback, 100);

    /* GUI record and attach */
    app->gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    /* Submenu (main menu view) */
    app->submenu = submenu_alloc();
    app->menu_stack = view_stack_alloc();
    app->menu_keys = ami_tool_menu_keys_alloc(app);
    view_stack_add_view(app->menu_stack, submenu_get_view(app->submenu));
    view_stack_add_view(app->menu_stack, app->menu_keys);
    view_dispatcher_add_view(
        app->view_dispatcher, AmiToolViewMenu, view_stack_get_view(app->menu_stack));
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->storage = furi_record_open(RECORD_STORAGE);
    app->bt = furi_record_open(RECORD_BT);

    app->text_buffer = furi_string_alloc();
    app->screen = ami_tool_screen_alloc(ami_tool_screen_ok_callback, app);
    view_dispatcher_add_view(app->view_dispatcher, AmiToolViewStatus, app->screen);

    app->info_widget = widget_alloc();
    app->info_stack = view_stack_alloc();
    app->info_header = ami_tool_header_alloc();
    view_stack_add_view(app->info_stack, widget_get_view(app->info_widget));
    view_stack_add_view(app->info_stack, app->info_header);
    view_dispatcher_add_view(
        app->view_dispatcher, AmiToolViewInfo, view_stack_get_view(app->info_stack));

    app->nfc = nfc_alloc();
    app->tag_data = mf_ultralight_alloc();

    /* The heap hands out zeroed memory, so all other fields start out clear */
    return app;
}

/* Free everything */
void ami_tool_free(AmiToolApp* app) {
    furi_assert(app);
    /* The threads and the listener use what is freed below */
    ami_tool_info_stop_emulation(app);
    ami_tool_info_abort_write(app);
    if(app->read_thread) {
        furi_thread_join(app->read_thread);
        furi_thread_free(app->read_thread);
    }
    ami_tool_usage_clear(app);

    view_dispatcher_remove_view(app->view_dispatcher, AmiToolViewMenu);
    view_dispatcher_remove_view(app->view_dispatcher, AmiToolViewStatus);
    view_dispatcher_remove_view(app->view_dispatcher, AmiToolViewInfo);

    view_stack_remove_view(app->menu_stack, app->menu_keys);
    view_stack_remove_view(app->menu_stack, submenu_get_view(app->submenu));
    view_stack_free(app->menu_stack);
    view_free(app->menu_keys);
    submenu_free(app->submenu);

    view_stack_free(app->info_stack);
    view_free(app->info_header);
    widget_free(app->info_widget);
    view_free(app->screen);
    furi_string_free(app->text_buffer);

    view_dispatcher_free(app->view_dispatcher);
    scene_manager_free(app->scene_manager);

    nfc_free(app->nfc);
    mf_ultralight_free(app->tag_data);
    ami_tool_reset_retail_key(app);

    furi_record_close(RECORD_BT);
    furi_record_close(RECORD_STORAGE);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    free(app);
}

/* Custom events from views -> SceneManager */
static bool ami_tool_custom_event_callback(void* context, uint32_t event) {
    furi_assert(context);
    AmiToolApp* app = context;
    /* OK on a message does what Back does */
    if(event == AmiToolEventScreenOk) {
        if(!scene_manager_handle_back_event(app->scene_manager)) {
            view_dispatcher_stop(app->view_dispatcher);
        }
        return true;
    }
    return scene_manager_handle_custom_event(app->scene_manager, event);
}

static void ami_tool_screen_ok_callback(uint32_t event, void* context) {
    AmiToolApp* app = context;
    view_dispatcher_send_custom_event(app->view_dispatcher, event);
}

/* Back button -> SceneManager (and scenes decide what to do) */
static bool ami_tool_back_event_callback(void* context) {
    furi_assert(context);
    AmiToolApp* app = context;
    return scene_manager_handle_back_event(app->scene_manager);
}

/* Ten times a second: feedback during emulation and the write progress bar */
static void ami_tool_tick_event_callback(void* context) {
    furi_assert(context);
    AmiToolApp* app = context;
    ami_tool_emulation_monitor_tick(app);
    if(app->write_in_progress && !app->write_cancel_requested && app->write_pages_done) {
        ami_tool_screen_set_progress(app->screen, app->write_pages_done, AMI_TOOL_WRITE_PAGES);
    }
    scene_manager_handle_tick_event(app->scene_manager);
}

/* Entry point (matches application.fam entry_point) */
int32_t ami_tool_app(void* p) {
    UNUSED(p);

    AmiToolApp* app = ami_tool_alloc();

    /* Start with main menu scene */
    scene_manager_next_scene(app->scene_manager, AmiToolSceneMainMenu);

    /* Main loop; returns when scene_manager_stop() called */
    view_dispatcher_run(app->view_dispatcher);

    /*
     * The loader can close the app without going through Back. Let the current scene
     * shut down, or BLE and NFC keep calling into code that has been unloaded.
     */
    scene_manager_stop(app->scene_manager);

    ami_tool_free(app);

    return 0;
}

AmiToolRetailKeyStatus ami_tool_load_retail_key(AmiToolApp* app) {
    furi_assert(app);

    File* file = storage_file_alloc(app->storage);
    AmiToolRetailKeyStatus status = AmiToolRetailKeyStatusStorageError;
    const char* path = APP_DATA_PATH(AMI_TOOL_RETAIL_KEY_FILENAME);

    if(storage_file_open(file, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        size_t read = storage_file_read(file, app->retail_key, sizeof(app->retail_key));
        if(read == AMI_TOOL_RETAIL_KEY_SIZE) {
            uint8_t extra = 0;
            size_t extra_read = storage_file_read(file, &extra, 1);
            if(extra_read == 0 && ami_tool_retail_key_has_valid_structure(app->retail_key, read)) {
                app->retail_key_loaded = true;
                status = AmiToolRetailKeyStatusOk;
            } else {
                ami_tool_reset_retail_key(app);
                status = (extra_read == 0) ? AmiToolRetailKeyStatusInvalidFormat :
                                             AmiToolRetailKeyStatusInvalidSize;
            }
        } else {
            ami_tool_reset_retail_key(app);
            status = AmiToolRetailKeyStatusInvalidSize;
        }
        storage_file_close(file);
    } else {
        ami_tool_reset_retail_key(app);
        status = AmiToolRetailKeyStatusNotFound;
    }

    storage_file_free(file);
    return status;
}

bool ami_tool_has_retail_key(const AmiToolApp* app) {
    return app->retail_key_loaded;
}
