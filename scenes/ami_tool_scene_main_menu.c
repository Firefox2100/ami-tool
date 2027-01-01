#include "ami_tool_i.h"

static void ami_tool_scene_main_menu_show_error(AmiToolApp* app, const char* message) {
    furi_assert(app);
    ami_tool_ui_message(app, "AmiTool", message ? message : "Unknown error");
    app->main_menu_error_visible = true;
}

static bool ami_tool_scene_main_menu_require_key(AmiToolApp* app) {
    furi_assert(app);

    if(ami_tool_has_retail_key(app)) {
        return true;
    }

    AmiToolRetailKeyStatus status = ami_tool_load_retail_key(app);
    switch(status) {
    case AmiToolRetailKeyStatusOk:
        return true;
    case AmiToolRetailKeyStatusNotFound:
        ami_tool_scene_main_menu_show_error(
            app, "Key file missing\nCopy key_retail.bin into the apps_data/ami_tool folder");
        break;
    case AmiToolRetailKeyStatusInvalidSize:
        ami_tool_scene_main_menu_show_error(
            app, "Bad key file\nkey_retail.bin has the wrong size");
        break;
    case AmiToolRetailKeyStatusInvalidFormat:
        ami_tool_scene_main_menu_show_error(
            app, "Bad key file\nkey_retail.bin is not a retail key");
        break;
    default:
        ami_tool_scene_main_menu_show_error(
            app, "Key file unreadable\nCheck key_retail.bin and the SD card");
        break;
    }
    return false;
}

/* Each item's index is the event it raises */
static const struct {
    const char* label;
    AmiToolCustomEvent event;
} ami_tool_main_menu_items[] = {
    {"Read", AmiToolEventMainMenuRead},
    {"Generate", AmiToolEventMainMenuGenerate},
    {"Blank Tag Emulation", AmiToolEventMainMenuAmiiboLink},
    {"Saved", AmiToolEventMainMenuSaved},
    {"Bluetooth", AmiToolEventMainMenuBluetooth},
    {"Exit", AmiToolEventMainMenuExit},
};

static void ami_tool_scene_main_menu_submenu_callback(void* context, uint32_t index) {
    AmiToolApp* app = context;
    app->main_menu_selected = index;
    view_dispatcher_send_custom_event(app->view_dispatcher, index);
}

void ami_tool_scene_main_menu_on_enter(void* context) {
    AmiToolApp* app = context;

    app->main_menu_error_visible = false;
    ami_tool_ui_menu(app, "AmiTool", NULL);
    for(size_t i = 0; i < COUNT_OF(ami_tool_main_menu_items); i++) {
        submenu_add_item(
            app->submenu,
            ami_tool_main_menu_items[i].label,
            ami_tool_main_menu_items[i].event,
            ami_tool_scene_main_menu_submenu_callback,
            app);
    }
    submenu_set_selected_item(app->submenu, app->main_menu_selected);
    view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewMenu);
}

bool ami_tool_scene_main_menu_on_event(void* context, SceneManagerEvent event) {
    AmiToolApp* app = context;

    if(event.type == SceneManagerEventTypeCustom) {
        switch(event.event) {
        case AmiToolEventMainMenuRead:
            scene_manager_next_scene(app->scene_manager, AmiToolSceneRead);
            return true;
        case AmiToolEventMainMenuGenerate:
            if(ami_tool_scene_main_menu_require_key(app)) {
                scene_manager_next_scene(app->scene_manager, AmiToolSceneGenerate);
            }
            return true;
        case AmiToolEventMainMenuSaved:
            scene_manager_next_scene(app->scene_manager, AmiToolSceneSaved);
            return true;
        case AmiToolEventMainMenuAmiiboLink:
            scene_manager_next_scene(app->scene_manager, AmiToolSceneAmiiboLink);
            return true;
        case AmiToolEventMainMenuBluetooth:
            scene_manager_next_scene(app->scene_manager, AmiToolSceneBluetooth);
            return true;
        case AmiToolEventMainMenuExit:
            scene_manager_stop(app->scene_manager);
            view_dispatcher_stop(app->view_dispatcher);
            return true;
        default:
            break;
        }
    } else if(event.type == SceneManagerEventTypeBack) {
        if(app->main_menu_error_visible) {
            app->main_menu_error_visible = false;
            view_dispatcher_switch_to_view(app->view_dispatcher, AmiToolViewMenu);
            return true;
        }
        /* Back from main menu exits the app */
        scene_manager_stop(app->scene_manager);
        view_dispatcher_stop(app->view_dispatcher);
        return true;
    }

    return false;
}

void ami_tool_scene_main_menu_on_exit(void* context) {
    UNUSED(context);
    /* Nothing to clean up */
}
