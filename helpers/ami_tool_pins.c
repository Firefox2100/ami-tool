#include "../ami_tool_i.h"
#include <ctype.h>
#include <string.h>

#define AMI_TOOL_PINS_PATH APP_DATA_PATH(AMI_TOOL_PINS_FILENAME)
#define AMI_TOOL_PINS_READ_BUFFER 64
/* Generous upper bound for the pin file; anything past this is ignored. */
#define AMI_TOOL_PINS_MAX_FILE_SIZE (AMI_TOOL_PINS_MAX * 32U)

/* Favorites list of the stock Archive app: one path per line, LF terminated. */
#define AMI_TOOL_ARCHIVE_FAV_PATH EXT_PATH("favorites.txt")
#define AMI_TOOL_ARCHIVE_FAV_TEMP_PATH EXT_PATH("favorites.ami_tool.tmp")
#define AMI_TOOL_ARCHIVE_NFC_PREFIX EXT_PATH("nfc") "/"
/* Refuse to rewrite a favorites file larger than this rather than truncate it. */
#define AMI_TOOL_ARCHIVE_FAV_MAX_FILE_SIZE (16U * 1024U)

bool ami_tool_pins_normalize_id(const char* input, char* output, size_t output_size) {
    if(!input || !output || output_size < (AMI_TOOL_PIN_ID_LEN + 1)) {
        return false;
    }

    size_t length = 0;
    for(; *input; input++) {
        char ch = *input;
        if(isspace((unsigned char)ch)) {
            continue;
        }
        if(!isxdigit((unsigned char)ch) || length >= AMI_TOOL_PIN_ID_LEN) {
            output[0] = '\0';
            return false;
        }
        output[length++] = (char)tolower((unsigned char)ch);
    }
    output[length] = '\0';
    return length == AMI_TOOL_PIN_ID_LEN;
}

static bool ami_tool_pins_read_path(
    AmiToolApp* app,
    const char* path,
    size_t max_size,
    bool truncate,
    FuriString* content) {
    furi_string_reset(content);
    if(!app || !app->storage) {
        return false;
    }

    File* file = storage_file_alloc(app->storage);
    if(!file) {
        return false;
    }

    bool ok = false;
    if(storage_file_open(file, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        if(truncate || storage_file_size(file) <= max_size) {
            uint8_t buffer[AMI_TOOL_PINS_READ_BUFFER];
            size_t read = 0;
            while(furi_string_size(content) < max_size &&
                  (read = storage_file_read(file, buffer, sizeof(buffer))) > 0) {
                for(size_t i = 0; i < read; i++) {
                    furi_string_push_back(content, (char)buffer[i]);
                }
            }
            ok = true;
        }
        storage_file_close(file);
    } else {
        /* A missing file simply means the list is empty. */
        ok = (storage_file_get_error(file) == FSE_NOT_EXIST);
    }

    storage_file_free(file);
    return ok;
}

static bool ami_tool_pins_read_file(AmiToolApp* app, FuriString* content) {
    return ami_tool_pins_read_path(
        app, AMI_TOOL_PINS_PATH, AMI_TOOL_PINS_MAX_FILE_SIZE, true, content);
}

static bool ami_tool_pins_write_file(AmiToolApp* app, const FuriString* content) {
    if(!app || !app->storage) {
        return false;
    }

    File* file = storage_file_alloc(app->storage);
    if(!file) {
        return false;
    }

    bool ok = false;
    if(storage_file_open(file, AMI_TOOL_PINS_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        size_t size = furi_string_size(content);
        ok = (size == 0) ||
             (storage_file_write(file, furi_string_get_cstr(content), size) == size);
        storage_file_close(file);
    }

    storage_file_free(file);
    return ok;
}

/* Advances cursor to the next valid pinned ID, skipping malformed lines. */
static bool ami_tool_pins_next(const char** cursor, char* id, size_t id_size) {
    const char* position = *cursor;
    while(*position) {
        const char* end = strchr(position, '\n');
        size_t length = end ? (size_t)(end - position) : strlen(position);

        char line[AMI_TOOL_PIN_ID_LEN + 8];
        bool valid = false;
        if(length < sizeof(line)) {
            memcpy(line, position, length);
            line[length] = '\0';
            valid = ami_tool_pins_normalize_id(line, id, id_size);
        }

        position = end ? end + 1 : position + length;
        if(valid) {
            *cursor = position;
            return true;
        }
    }

    *cursor = position;
    return false;
}

bool ami_tool_pins_is_pinned(AmiToolApp* app, const char* id_hex) {
    char target[AMI_TOOL_PIN_ID_LEN + 1];
    if(!ami_tool_pins_normalize_id(id_hex, target, sizeof(target))) {
        return false;
    }

    FuriString* content = furi_string_alloc();
    bool found = false;
    if(ami_tool_pins_read_file(app, content)) {
        const char* cursor = furi_string_get_cstr(content);
        char id[AMI_TOOL_PIN_ID_LEN + 1];
        while(ami_tool_pins_next(&cursor, id, sizeof(id))) {
            if(strcmp(id, target) == 0) {
                found = true;
                break;
            }
        }
    }
    furi_string_free(content);
    return found;
}

AmiToolPinResult ami_tool_pins_toggle(AmiToolApp* app, const char* id_hex) {
    char target[AMI_TOOL_PIN_ID_LEN + 1];
    if(!ami_tool_pins_normalize_id(id_hex, target, sizeof(target))) {
        return AmiToolPinResultInvalidId;
    }

    FuriString* content = furi_string_alloc();
    FuriString* updated = furi_string_alloc();
    AmiToolPinResult result = AmiToolPinResultError;

    do {
        if(!ami_tool_pins_read_file(app, content)) {
            break;
        }

        bool found = false;
        size_t count = 0;
        const char* cursor = furi_string_get_cstr(content);
        char id[AMI_TOOL_PIN_ID_LEN + 1];
        while(ami_tool_pins_next(&cursor, id, sizeof(id))) {
            if(strcmp(id, target) == 0) {
                found = true;
                continue;
            }
            if(count >= AMI_TOOL_PINS_MAX) {
                continue;
            }
            furi_string_cat_printf(updated, "%s\n", id);
            count++;
        }

        if(!found) {
            if(count >= AMI_TOOL_PINS_MAX) {
                result = AmiToolPinResultFull;
                break;
            }
            furi_string_cat_printf(updated, "%s\n", target);
        }

        if(!ami_tool_pins_write_file(app, updated)) {
            break;
        }

        result = found ? AmiToolPinResultUnpinned : AmiToolPinResultPinned;
    } while(false);

    furi_string_free(updated);
    furi_string_free(content);
    return result;
}

bool ami_tool_pins_load(AmiToolApp* app, FuriString** ids, size_t max_ids, size_t* out_count) {
    if(out_count) {
        *out_count = 0;
    }
    if(!ids || max_ids == 0) {
        return false;
    }

    FuriString* content = furi_string_alloc();
    bool ok = ami_tool_pins_read_file(app, content);
    size_t count = 0;
    if(ok) {
        const char* cursor = furi_string_get_cstr(content);
        char id[AMI_TOOL_PIN_ID_LEN + 1];
        while(count < max_ids && ami_tool_pins_next(&cursor, id, sizeof(id))) {
            if(!ids[count]) {
                break;
            }
            furi_string_set_str(ids[count], id);
            count++;
        }
    }
    furi_string_free(content);

    if(out_count) {
        *out_count = count;
    }
    return ok;
}

/* Yields each non-empty line (without its LF) and advances cursor past it. */
static bool ami_tool_pins_next_line(const char** cursor, const char** line, size_t* length) {
    const char* position = *cursor;
    while(*position) {
        const char* end = strchr(position, '\n');
        size_t line_length = end ? (size_t)(end - position) : strlen(position);
        const char* start = position;
        position = end ? end + 1 : position + line_length;
        if(line_length > 0) {
            *cursor = position;
            *line = start;
            *length = line_length;
            return true;
        }
    }
    *cursor = position;
    return false;
}

/* True when line is an Archive entry for a file this app saved for id: /ext/nfc/<ID>-*.nfc */
static bool ami_tool_pins_is_favorite_for_id(const char* line, size_t length, const char* id) {
    while(length > 0 && line[length - 1] == '\r') {
        length--;
    }

    const size_t prefix_length = strlen(AMI_TOOL_ARCHIVE_NFC_PREFIX);
    const size_t suffix_length = strlen(".nfc");
    if(length < prefix_length + AMI_TOOL_PIN_ID_LEN + 1 + suffix_length) {
        return false;
    }
    if(strncmp(line, AMI_TOOL_ARCHIVE_NFC_PREFIX, prefix_length) != 0) {
        return false;
    }
    const char* name = line + prefix_length;
    if(strncasecmp(name, id, AMI_TOOL_PIN_ID_LEN) != 0 || name[AMI_TOOL_PIN_ID_LEN] != '-') {
        return false;
    }
    /* Only match files directly in the NFC folder, not in subfolders. */
    if(memchr(name, '/', length - prefix_length) != NULL) {
        return false;
    }
    return strncasecmp(line + length - suffix_length, ".nfc", suffix_length) == 0;
}

static bool ami_tool_pins_write_path(
    AmiToolApp* app,
    const char* path,
    FS_OpenMode open_mode,
    const char* data,
    size_t size) {
    File* file = storage_file_alloc(app->storage);
    if(!file) {
        return false;
    }
    bool ok = false;
    if(storage_file_open(file, path, FSAM_WRITE, open_mode)) {
        ok = (size == 0) || (storage_file_write(file, data, size) == size);
        storage_file_close(file);
    }
    storage_file_free(file);
    return ok;
}

bool ami_tool_pins_add_favorite(AmiToolApp* app, const char* nfc_file_name) {
    if(!app || !app->storage || !nfc_file_name || nfc_file_name[0] == '\0' ||
       strchr(nfc_file_name, '/') != NULL) {
        return false;
    }

    FuriString* entry = furi_string_alloc_printf("%s%s", AMI_TOOL_ARCHIVE_NFC_PREFIX, nfc_file_name);
    FuriString* content = furi_string_alloc();
    bool ok = false;

    do {
        if(!ami_tool_pins_read_path(
               app,
               AMI_TOOL_ARCHIVE_FAV_PATH,
               AMI_TOOL_ARCHIVE_FAV_MAX_FILE_SIZE,
               false,
               content)) {
            break;
        }

        const char* cursor = furi_string_get_cstr(content);
        const char* line = NULL;
        size_t length = 0;
        bool present = false;
        while(ami_tool_pins_next_line(&cursor, &line, &length)) {
            while(length > 0 && line[length - 1] == '\r') {
                length--;
            }
            if(length == furi_string_size(entry) &&
               strncmp(line, furi_string_get_cstr(entry), length) == 0) {
                present = true;
                break;
            }
        }
        if(present) {
            ok = true;
            break;
        }

        /* Archive drops a final line with no LF, so terminate it before appending. */
        size_t size = furi_string_size(content);
        bool needs_newline = size > 0 && furi_string_get_cstr(content)[size - 1] != '\n';
        FuriString* append = furi_string_alloc_printf(
            "%s%s\n", needs_newline ? "\n" : "", furi_string_get_cstr(entry));
        ok = ami_tool_pins_write_path(
            app,
            AMI_TOOL_ARCHIVE_FAV_PATH,
            FSOM_OPEN_APPEND,
            furi_string_get_cstr(append),
            furi_string_size(append));
        furi_string_free(append);
    } while(false);

    furi_string_free(content);
    furi_string_free(entry);
    return ok;
}

bool ami_tool_pins_remove_favorites(AmiToolApp* app, const char* id_hex) {
    char id[AMI_TOOL_PIN_ID_LEN + 1];
    if(!app || !app->storage || !ami_tool_pins_normalize_id(id_hex, id, sizeof(id))) {
        return false;
    }

    FuriString* content = furi_string_alloc();
    FuriString* kept = furi_string_alloc();
    bool ok = false;

    do {
        if(!ami_tool_pins_read_path(
               app,
               AMI_TOOL_ARCHIVE_FAV_PATH,
               AMI_TOOL_ARCHIVE_FAV_MAX_FILE_SIZE,
               false,
               content)) {
            break;
        }

        bool removed = false;
        const char* cursor = furi_string_get_cstr(content);
        const char* line = NULL;
        size_t length = 0;
        while(ami_tool_pins_next_line(&cursor, &line, &length)) {
            if(ami_tool_pins_is_favorite_for_id(line, length, id)) {
                removed = true;
                continue;
            }
            furi_string_cat_printf(kept, "%.*s\n", (int)length, line);
        }
        if(!removed) {
            ok = true;
            break;
        }

        /* Same commit sequence as the Archive app: write a temp file, then swap it in. */
        if(furi_string_empty(kept)) {
            FS_Error error = storage_common_remove(app->storage, AMI_TOOL_ARCHIVE_FAV_PATH);
            ok = (error == FSE_OK) || (error == FSE_NOT_EXIST);
            break;
        }
        if(!ami_tool_pins_write_path(
               app,
               AMI_TOOL_ARCHIVE_FAV_TEMP_PATH,
               FSOM_CREATE_ALWAYS,
               furi_string_get_cstr(kept),
               furi_string_size(kept))) {
            storage_common_remove(app->storage, AMI_TOOL_ARCHIVE_FAV_TEMP_PATH);
            break;
        }
        storage_common_remove(app->storage, AMI_TOOL_ARCHIVE_FAV_PATH);
        ok = storage_common_rename(
                 app->storage, AMI_TOOL_ARCHIVE_FAV_TEMP_PATH, AMI_TOOL_ARCHIVE_FAV_PATH) ==
             FSE_OK;
    } while(false);

    furi_string_free(kept);
    furi_string_free(content);
    return ok;
}
