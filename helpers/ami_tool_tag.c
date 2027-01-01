/*
 * The tag held in memory: its UID, password and PACK, and the ways of filling it
 * from an amiibo ID or a received dump.
 */
#include "ami_tool_i.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static int8_t ami_tool_hex_value(char ch) {
    if(ch >= '0' && ch <= '9') return (int8_t)(ch - '0');
    ch = (char)tolower((unsigned char)ch);
    if(ch >= 'a' && ch <= 'f') return (int8_t)(ch - 'a' + 10);
    return -1;
}

bool ami_tool_parse_hex(const char* hex, uint8_t* out, size_t size) {
    for(size_t i = 0; i < size; i++) {
        /* A NUL is not a digit, so a short string stops here without overrunning */
        int8_t high = ami_tool_hex_value(hex[i * 2]);
        int8_t low = (high >= 0) ? ami_tool_hex_value(hex[i * 2 + 1]) : -1;
        if(low < 0) return false;
        out[i] = (uint8_t)((high << 4) | low);
    }
    return true;
}

/* The 7 byte UID as laid out in pages 0 and 1 of a dump */
static void ami_tool_dump_uid(const MfUltralightData* tag_data, uint8_t uid[7]) {
    memcpy(uid, tag_data->page[0].data, 3);
    memcpy(uid + 3, tag_data->page[1].data, 4);
}

bool ami_tool_compute_password_from_uid(
    const uint8_t* uid,
    size_t uid_len,
    MfUltralightAuthPassword* password) {
    if((uid_len < 7) || !uid || !password) {
        return false;
    }

    password->data[0] = 0xAA ^ (uid[1] ^ uid[3]);
    password->data[1] = 0x55 ^ (uid[2] ^ uid[4]);
    password->data[2] = 0xAA ^ (uid[3] ^ uid[5]);
    password->data[3] = 0x55 ^ (uid[4] ^ uid[6]);

    return true;
}

void ami_tool_restore_hidden_pages(AmiToolApp* app) {
    if(!app || !app->tag_data || app->tag_data->pages_total < 135) {
        return;
    }
    /* Page 4 starts with 0xA5 on Amiibo; leave other NTAG215 data alone */
    if(app->tag_data->page[4].data[0] != 0xA5) {
        return;
    }

    static const uint8_t unread[MF_ULTRALIGHT_PAGE_SIZE] = {0};
    static const uint8_t amiibo_pack[MF_ULTRALIGHT_PAGE_SIZE] = {0x80, 0x80, 0x00, 0x00};
    uint8_t* password = app->tag_data->page[133].data;
    uint8_t* pack = app->tag_data->page[134].data;

    if(app->tag_password_valid && memcmp(password, unread, sizeof(unread)) == 0) {
        memcpy(password, app->tag_password.data, sizeof(app->tag_password.data));
    }
    if(memcmp(pack, unread, sizeof(unread)) == 0) {
        memcpy(pack, amiibo_pack, sizeof(amiibo_pack));
    }
    memcpy(app->tag_pack, pack, sizeof(app->tag_pack));
    app->tag_pack_valid = true;
}

void ami_tool_store_uid(AmiToolApp* app, const uint8_t* uid, size_t len) {
    if(!app) return;
    if(!uid || len == 0) {
        memset(app->last_uid, 0, sizeof(app->last_uid));
        app->last_uid_len = 0;
        app->last_uid_valid = false;
        return;
    }
    if(len > sizeof(app->last_uid)) {
        len = sizeof(app->last_uid);
    }
    memcpy(app->last_uid, uid, len);
    app->last_uid_len = len;
    app->last_uid_valid = true;
}

void ami_tool_set_password_from_uid(AmiToolApp* app, const uint8_t* uid, size_t uid_len) {
    app->tag_password_valid = ami_tool_compute_password_from_uid(uid, uid_len, &app->tag_password);
    if(!app->tag_password_valid) {
        memset(&app->tag_password, 0, sizeof(app->tag_password));
    }
}

/* Takes the UID, password and PACK from a dump that was just read or loaded */
void ami_tool_cache_loaded_tag(AmiToolApp* app) {
    if(app->tag_data->pages_total > 0) {
        size_t pack_page = app->tag_data->pages_total - 1;
        memcpy(app->tag_pack, app->tag_data->page[pack_page].data, sizeof(app->tag_pack));
        app->tag_pack_valid = true;
    }

    size_t uid_len = 0;
    const uint8_t* uid = mf_ultralight_get_uid(app->tag_data, &uid_len);
    if(uid && uid_len > 0) {
        ami_tool_store_uid(app, uid, uid_len);
    }
    ami_tool_set_password_from_uid(app, uid, uid_len);

    ami_tool_restore_hidden_pages(app);
}

void ami_tool_clear_cached_tag(AmiToolApp* app) {
    if(!app) return;
    ami_tool_info_stop_emulation(app);
    app->info_actions_visible = false;
    app->info_action_message_visible = false;
    ami_tool_usage_clear(app);
    app->tag_data_valid = false;
    if(app->tag_data) {
        mf_ultralight_reset(app->tag_data);
    }
    app->tag_password_valid = false;
    memset(&app->tag_password, 0, sizeof(app->tag_password));
    app->tag_pack_valid = false;
    memset(app->tag_pack, 0, sizeof(app->tag_pack));
    app->amiibo_link_completion_marker_valid = false;
    memset(app->amiibo_link_completion_marker, 0, sizeof(app->amiibo_link_completion_marker));
}

bool ami_tool_extract_amiibo_id(const MfUltralightData* tag_data, char* buffer, size_t buffer_size) {
    if(!tag_data || !buffer || buffer_size < 17) {
        return false;
    }
    const size_t start_page = 21;
    if(tag_data->pages_total <= (start_page + 1)) {
        return false;
    }

    uint8_t raw[8];
    for(size_t i = 0; i < 4; i++) {
        raw[i] = tag_data->page[start_page].data[i];
        raw[i + 4] = tag_data->page[start_page + 1].data[i];
    }

    for(size_t i = 0; i < 8; i++) {
        snprintf(buffer + (i * 2), buffer_size - (i * 2), "%02X", raw[i]);
    }
    buffer[16] = '\0';

    return true;
}

bool ami_tool_info_rebuild_dump_for_uid(AmiToolApp* app, const uint8_t* uid, size_t uid_len) {
    if(!app->tag_data || !app->tag_data_valid) {
        return false;
    }

    ami_tool_info_stop_emulation(app);

    if(!ami_tool_has_retail_key(app)) {
        if(ami_tool_load_retail_key(app) != AmiToolRetailKeyStatusOk) {
            return false;
        }
    }

    const DumpedKeys* keys = (const DumpedKeys*)app->retail_key;
    DerivedKey old_data_key = {0};
    DerivedKey old_tag_key = {0};
    DerivedKey new_data_key = {0};
    DerivedKey new_tag_key = {0};
    DerivedKey* cleanup_key = &old_data_key;

    if(amiibo_derive_key(&keys->data, app->tag_data, &old_data_key) != RfidxStatusOk) {
        return false;
    }
    if(amiibo_derive_key(&keys->tag, app->tag_data, &old_tag_key) != RfidxStatusOk) {
        return false;
    }

    if(amiibo_cipher(&old_data_key, app->tag_data) != RfidxStatusOk) {
        return false;
    }

    RfidxStatus status;
    if(uid && uid_len >= 7) {
        status = amiibo_set_uid(app->tag_data, uid, uid_len);
    } else {
        status = amiibo_change_uid(app->tag_data);
    }
    if(status != RfidxStatusOk) {
        goto cleanup;
    }

    if(amiibo_derive_key(&keys->data, app->tag_data, &new_data_key) != RfidxStatusOk) goto cleanup;
    if(amiibo_derive_key(&keys->tag, app->tag_data, &new_tag_key) != RfidxStatusOk) goto cleanup;
    cleanup_key = &new_data_key;

    if(amiibo_sign_payload(&new_tag_key, &new_data_key, app->tag_data) != RfidxStatusOk)
        goto cleanup;

    if(amiibo_cipher(&new_data_key, app->tag_data) != RfidxStatusOk) goto cleanup;

    amiibo_configure_rf_interface(app->tag_data);

    uint8_t new_uid[7];
    ami_tool_dump_uid(app->tag_data, new_uid);
    ami_tool_store_uid(app, new_uid, sizeof(new_uid));
    ami_tool_set_password_from_uid(app, new_uid, sizeof(new_uid));

    return true;

cleanup:
    /* The dump is still decrypted here; put it back the way it was stored */
    amiibo_cipher(cleanup_key, app->tag_data);
    amiibo_configure_rf_interface(app->tag_data);
    return false;
}

/* Records the UID, password and PACK of a complete dump and marks it usable */
static void ami_tool_info_finalize_dump(AmiToolApp* app) {
    uint8_t uid[7];
    ami_tool_dump_uid(app->tag_data, uid);
    ami_tool_store_uid(app, uid, sizeof(uid));
    ami_tool_set_password_from_uid(app, uid, sizeof(uid));

    static const uint8_t default_pack[4] = {0x80, 0x80, 0x00, 0x00};
    memcpy(app->tag_pack, default_pack, sizeof(default_pack));
    app->tag_pack_valid = true;

    app->tag_data_valid = true;
}

/* Takes over a raw NTAG215 dump received from another device */
bool ami_tool_info_load_dump(AmiToolApp* app, const uint8_t* dump, size_t size) {
    const size_t pages = 135;
    if(!app || !app->tag_data || !dump || size > pages * MF_ULTRALIGHT_PAGE_SIZE) {
        return false;
    }

    ami_tool_clear_cached_tag(app);
    app->tag_data->type = MfUltralightTypeNTAG215;
    app->tag_data->pages_total = pages;
    app->tag_data->pages_read = pages;
    memcpy((uint8_t*)app->tag_data->page, dump, size);
    amiibo_configure_rf_interface(app->tag_data);

    ami_tool_info_finalize_dump(app);
    return true;
}

/* Reporting the failure reason is adapted from PR #5 by savemosca. */
bool ami_tool_info_build_dump(AmiToolApp* app, const char* id_hex, const char** error_message) {
    furi_assert(error_message);

    if(!app || !app->tag_data || !id_hex) {
        *error_message = "Missing data buffer";
        return false;
    }

    uint8_t uuid[8];
    if(!ami_tool_parse_hex(id_hex, uuid, sizeof(uuid))) {
        *error_message = "Invalid character ID";
        return false;
    }

    ami_tool_clear_cached_tag(app);

    RfidxStatus status = amiibo_generate(uuid, app->tag_data);
    if(status != RfidxStatusOk) {
        *error_message = "Tag data setup failed";
        return false;
    }

    if(!ami_tool_has_retail_key(app)) {
        *error_message = "Retail key not loaded";
        return false;
    }

    const DumpedKeys* keys = (const DumpedKeys*)app->retail_key;
    DerivedKey data_key = {0};
    DerivedKey tag_key = {0};

    status = amiibo_derive_key(&keys->data, app->tag_data, &data_key);
    if(status != RfidxStatusOk) {
        *error_message = "Data key derivation failed";
        return false;
    }
    status = amiibo_derive_key(&keys->tag, app->tag_data, &tag_key);
    if(status != RfidxStatusOk) {
        *error_message = "Tag key derivation failed";
        return false;
    }

    status = amiibo_sign_payload(&tag_key, &data_key, app->tag_data);
    if(status != RfidxStatusOk) {
        *error_message = "Signing failed";
        return false;
    }

    status = amiibo_cipher(&data_key, app->tag_data);
    if(status != RfidxStatusOk) {
        *error_message = "Encryption failed";
        return false;
    }

    ami_tool_info_finalize_dump(app);
    return true;
}
