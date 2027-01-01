#include "../ami_tool_i.h"
#include <ctype.h>
#include <string.h>
#include <strings.h>

/*
 * Pin list: one entry per line, "<id>" or "<id>|<favorite path>", where id is
 * 16 lowercase hex digits and the path is the .nfc file added to Archive favorites.
 */
#define AMI_TOOL_PINS_PATH          APP_DATA_PATH(AMI_TOOL_PINS_FILENAME)
#define AMI_TOOL_PINS_READ_BUFFER   64
/* Generous upper bound for the pin file; anything past this is ignored. */
#define AMI_TOOL_PINS_MAX_FILE_SIZE (AMI_TOOL_PINS_MAX * 128U)
#define AMI_TOOL_PINS_SEPARATOR     '|'

/* Favorites list of the stock Archive app: one path per line, LF terminated. */
#define AMI_TOOL_ARCHIVE_FAV_PATH          EXT_PATH("favorites.txt")
#define AMI_TOOL_ARCHIVE_FAV_TEMP_PATH     EXT_PATH("favorites.ami_tool.tmp")
#define AMI_TOOL_ARCHIVE_NFC_FOLDER        EXT_PATH("nfc")
#define AMI_TOOL_ARCHIVE_NFC_PREFIX        AMI_TOOL_ARCHIVE_NFC_FOLDER "/"
/* Refuse to rewrite a favorites file larger than this rather than truncate it. */
#define AMI_TOOL_ARCHIVE_FAV_MAX_FILE_SIZE (16U * 1024U)

/* Pinned dumps are saved here under the amiibo's name, so Archive lists them readably. */
#define AMI_TOOL_PINS_NFC_FOLDER      AMI_TOOL_ARCHIVE_NFC_PREFIX "Amiibo Pins"
#define AMI_TOOL_PINS_FILE_NAME_MAX   48U
#define AMI_TOOL_PINS_NAME_SUFFIX_MAX 99U

typedef struct {
    char id[AMI_TOOL_PIN_ID_LEN + 1];
    const char* path;
    size_t path_length;
} AmiToolPinEntry;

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
            while(furi_string_size(content) < max_size) {
                size_t read = storage_file_read(file, buffer, sizeof(buffer));
                if(read == 0) break;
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

static bool ami_tool_pins_write_path(
    AmiToolApp* app,
    const char* path,
    FS_OpenMode open_mode,
    const char* data,
    size_t size) {
    if(!app || !app->storage) {
        return false;
    }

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

static bool ami_tool_pins_read_file(AmiToolApp* app, FuriString* content) {
    return ami_tool_pins_read_path(
        app, AMI_TOOL_PINS_PATH, AMI_TOOL_PINS_MAX_FILE_SIZE, true, content);
}

static bool ami_tool_pins_write_file(AmiToolApp* app, const FuriString* content) {
    return ami_tool_pins_write_path(
        app,
        AMI_TOOL_PINS_PATH,
        FSOM_CREATE_ALWAYS,
        furi_string_get_cstr(content),
        furi_string_size(content));
}

/* Yields each non-empty line (without its LF or trailing CR) and advances cursor past it. */
static bool ami_tool_pins_next_line(const char** cursor, const char** line, size_t* length) {
    const char* position = *cursor;
    while(*position) {
        const char* end = strchr(position, '\n');
        size_t line_length = end ? (size_t)(end - position) : strlen(position);
        const char* start = position;
        position = end ? end + 1 : position + line_length;
        while(line_length > 0 && start[line_length - 1] == '\r') {
            line_length--;
        }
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

/* Advances cursor to the next valid pin entry, skipping malformed lines. */
static bool ami_tool_pins_next(const char** cursor, AmiToolPinEntry* entry) {
    const char* line = NULL;
    size_t length = 0;
    while(ami_tool_pins_next_line(cursor, &line, &length)) {
        const char* separator = memchr(line, AMI_TOOL_PINS_SEPARATOR, length);
        size_t id_length = separator ? (size_t)(separator - line) : length;

        char id_text[AMI_TOOL_PIN_ID_LEN + 8];
        if(id_length >= sizeof(id_text)) {
            continue;
        }
        memcpy(id_text, line, id_length);
        id_text[id_length] = '\0';
        if(!ami_tool_pins_normalize_id(id_text, entry->id, sizeof(entry->id))) {
            continue;
        }

        if(separator) {
            entry->path = separator + 1;
            entry->path_length = length - id_length - 1;
        } else {
            entry->path = NULL;
            entry->path_length = 0;
        }
        return true;
    }
    return false;
}

static void ami_tool_pins_append_entry(FuriString* out, const AmiToolPinEntry* entry) {
    if(entry->path_length > 0) {
        furi_string_cat_printf(
            out,
            "%s%c%.*s\n",
            entry->id,
            AMI_TOOL_PINS_SEPARATOR,
            (int)entry->path_length,
            entry->path);
    } else {
        furi_string_cat_printf(out, "%s\n", entry->id);
    }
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
        AmiToolPinEntry entry;
        while(ami_tool_pins_next(&cursor, &entry)) {
            if(strcmp(entry.id, target) == 0) {
                found = true;
                break;
            }
        }
    }
    furi_string_free(content);
    return found;
}

AmiToolPinResult
    ami_tool_pins_toggle(AmiToolApp* app, const char* id_hex, FuriString* removed_path) {
    if(removed_path) {
        furi_string_reset(removed_path);
    }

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
        AmiToolPinEntry entry;
        while(ami_tool_pins_next(&cursor, &entry)) {
            if(strcmp(entry.id, target) == 0) {
                if(!found && removed_path && entry.path_length > 0) {
                    furi_string_set_strn(removed_path, entry.path, entry.path_length);
                }
                found = true;
                continue;
            }
            if(count >= AMI_TOOL_PINS_MAX) {
                continue;
            }
            ami_tool_pins_append_entry(updated, &entry);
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

bool ami_tool_pins_set_favorite_path(AmiToolApp* app, const char* id_hex, const char* path) {
    char target[AMI_TOOL_PIN_ID_LEN + 1];
    if(!path || strchr(path, '\n') ||
       !ami_tool_pins_normalize_id(id_hex, target, sizeof(target))) {
        return false;
    }

    FuriString* content = furi_string_alloc();
    FuriString* updated = furi_string_alloc();
    bool ok = false;

    if(ami_tool_pins_read_file(app, content)) {
        bool found = false;
        const char* cursor = furi_string_get_cstr(content);
        AmiToolPinEntry entry;
        while(ami_tool_pins_next(&cursor, &entry)) {
            if(strcmp(entry.id, target) == 0) {
                if(found) {
                    continue;
                }
                found = true;
                entry.path = path;
                entry.path_length = strlen(path);
            }
            ami_tool_pins_append_entry(updated, &entry);
        }
        ok = found && ami_tool_pins_write_file(app, updated);
    }

    furi_string_free(updated);
    furi_string_free(content);
    return ok;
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
        AmiToolPinEntry entry;
        while(count < max_ids && ami_tool_pins_next(&cursor, &entry)) {
            if(!ids[count]) {
                break;
            }
            furi_string_set_str(ids[count], entry.id);
            count++;
        }
    }
    furi_string_free(content);

    if(out_count) {
        *out_count = count;
    }
    return ok;
}

/* Copies name into a FAT-safe, ASCII-only file name stem. */
static void ami_tool_pins_sanitize_name(const char* name, FuriString* out) {
    furi_string_reset(out);
    const unsigned char* input = (const unsigned char*)name;

    while(input && *input && furi_string_size(out) < AMI_TOOL_PINS_FILE_NAME_MAX) {
        unsigned char ch = *input;
        if(ch < 0x80) {
            input++;
            if(ch < 0x20 || strchr("\\/:*?\"<>|", ch) != NULL) {
                ch = (ch == '/' || ch == '\\') ? '-' : ' ';
            }
            if(ch == ' ' && (furi_string_empty(out) ||
                             furi_string_get_char(out, furi_string_size(out) - 1) == ' ')) {
                continue;
            }
            furi_string_push_back(out, (char)ch);
            continue;
        }

        /* Map the accented letters and quotes used in amiibo names; drop anything else. */
        char replacement = '\0';
        size_t sequence = 1;
        if(ch == 0xC3 && input[1]) {
            unsigned char next = input[1];
            sequence = 2;
            if(next >= 0x80 && next <= 0x85)
                replacement = 'A';
            else if(next == 0x87)
                replacement = 'C';
            else if(next >= 0x88 && next <= 0x8B)
                replacement = 'E';
            else if(next >= 0x8C && next <= 0x8F)
                replacement = 'I';
            else if(next == 0x91)
                replacement = 'N';
            else if((next >= 0x92 && next <= 0x96) || next == 0x98)
                replacement = 'O';
            else if(next >= 0x99 && next <= 0x9C)
                replacement = 'U';
            else if(next >= 0xA0 && next <= 0xA5)
                replacement = 'a';
            else if(next == 0xA7)
                replacement = 'c';
            else if(next >= 0xA8 && next <= 0xAB)
                replacement = 'e';
            else if(next >= 0xAC && next <= 0xAF)
                replacement = 'i';
            else if(next == 0xB1)
                replacement = 'n';
            else if((next >= 0xB2 && next <= 0xB6) || next == 0xB8)
                replacement = 'o';
            else if(next >= 0xB9 && next <= 0xBC)
                replacement = 'u';
        } else if(ch == 0xC5 && input[1]) {
            unsigned char next = input[1];
            sequence = 2;
            if(next == 0x8C)
                replacement = 'O';
            else if(next == 0x8D)
                replacement = 'o';
            else if(next == 0xAA)
                replacement = 'U';
            else if(next == 0xAB)
                replacement = 'u';
        } else if(ch == 0xE2 && input[1] == 0x80 && input[2]) {
            unsigned char next = input[2];
            sequence = 3;
            if(next == 0x98 || next == 0x99 || next == 0x9C || next == 0x9D)
                replacement = '\'';
            else if(next == 0x93 || next == 0x94)
                replacement = '-';
        } else {
            /* Skip an unmapped multi-byte sequence. */
            while(input[sequence] >= 0x80 && input[sequence] < 0xC0) {
                sequence++;
            }
        }

        for(size_t i = 0; i < sequence && *input; i++) {
            input++;
        }
        if(replacement) {
            furi_string_push_back(out, replacement);
        }
    }

    /* FAT rejects names ending in spaces or dots. */
    while(!furi_string_empty(out)) {
        char last = furi_string_get_char(out, furi_string_size(out) - 1);
        if(last != ' ' && last != '.') {
            break;
        }
        furi_string_left(out, furi_string_size(out) - 1);
    }
    if(furi_string_empty(out)) {
        furi_string_set_str(out, "Amiibo");
    }
}

/* True if another pin (not except_id) already owns path. */
static bool ami_tool_pins_path_in_use(
    const FuriString* pins,
    const FuriString* path,
    const char* except_id) {
    const char* cursor = furi_string_get_cstr(pins);
    AmiToolPinEntry entry;
    while(ami_tool_pins_next(&cursor, &entry)) {
        if(strcmp(entry.id, except_id) == 0) {
            continue;
        }
        if(entry.path && entry.path_length == furi_string_size(path) &&
           strncasecmp(entry.path, furi_string_get_cstr(path), entry.path_length) == 0) {
            return true;
        }
    }
    return false;
}

bool ami_tool_pins_build_favorite_path(
    AmiToolApp* app,
    const char* id_hex,
    const char* name,
    FuriString* out_path) {
    char id[AMI_TOOL_PIN_ID_LEN + 1];
    if(!app || !app->storage || !out_path || !ami_tool_pins_normalize_id(id_hex, id, sizeof(id))) {
        return false;
    }

    storage_simply_mkdir(app->storage, AMI_TOOL_ARCHIVE_NFC_FOLDER);
    storage_simply_mkdir(app->storage, AMI_TOOL_PINS_NFC_FOLDER);
    if(!storage_dir_exists(app->storage, AMI_TOOL_PINS_NFC_FOLDER)) {
        return false;
    }

    FuriString* pins = furi_string_alloc();
    FuriString* stem = furi_string_alloc();
    bool ok = false;

    if(ami_tool_pins_read_file(app, pins)) {
        ami_tool_pins_sanitize_name(name, stem);
        /* Several amiibo share a name, so number later ones: "Ken", "Ken 2", ... */
        for(unsigned int suffix = 1; suffix <= AMI_TOOL_PINS_NAME_SUFFIX_MAX; suffix++) {
            if(suffix == 1) {
                furi_string_printf(
                    out_path, "%s/%s.nfc", AMI_TOOL_PINS_NFC_FOLDER, furi_string_get_cstr(stem));
            } else {
                furi_string_printf(
                    out_path,
                    "%s/%s %u.nfc",
                    AMI_TOOL_PINS_NFC_FOLDER,
                    furi_string_get_cstr(stem),
                    suffix);
            }
            if(!ami_tool_pins_path_in_use(pins, out_path, id)) {
                ok = true;
                break;
            }
        }
    }

    furi_string_free(stem);
    furi_string_free(pins);
    if(!ok) {
        furi_string_reset(out_path);
    }
    return ok;
}

bool ami_tool_pins_add_favorite(AmiToolApp* app, const char* path) {
    if(!app || !app->storage || !path ||
       strncmp(path, AMI_TOOL_ARCHIVE_NFC_PREFIX, strlen(AMI_TOOL_ARCHIVE_NFC_PREFIX)) != 0 ||
       strchr(path, '\n') != NULL) {
        return false;
    }

    FuriString* content = furi_string_alloc();
    bool ok = false;

    do {
        if(!ami_tool_pins_read_path(
               app, AMI_TOOL_ARCHIVE_FAV_PATH, AMI_TOOL_ARCHIVE_FAV_MAX_FILE_SIZE, false, content)) {
            break;
        }

        const size_t path_length = strlen(path);
        const char* cursor = furi_string_get_cstr(content);
        const char* line = NULL;
        size_t length = 0;
        bool present = false;
        while(ami_tool_pins_next_line(&cursor, &line, &length)) {
            if(length == path_length && strncmp(line, path, length) == 0) {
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
        FuriString* append = furi_string_alloc_printf("%s%s\n", needs_newline ? "\n" : "", path);
        ok = ami_tool_pins_write_path(
            app,
            AMI_TOOL_ARCHIVE_FAV_PATH,
            FSOM_OPEN_APPEND,
            furi_string_get_cstr(append),
            furi_string_size(append));
        furi_string_free(append);
    } while(false);

    furi_string_free(content);
    return ok;
}

/* True for the older /ext/nfc/<ID>-<UID>.nfc favorites this app used to add. */
static bool ami_tool_pins_is_legacy_favorite(const char* line, size_t length, const char* id) {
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

bool ami_tool_pins_remove_favorites(AmiToolApp* app, const char* id_hex, const char* path) {
    char id[AMI_TOOL_PIN_ID_LEN + 1];
    if(!app || !app->storage || !ami_tool_pins_normalize_id(id_hex, id, sizeof(id))) {
        return false;
    }
    const size_t path_length = path ? strlen(path) : 0;

    FuriString* content = furi_string_alloc();
    FuriString* kept = furi_string_alloc();
    bool ok = false;

    do {
        if(!ami_tool_pins_read_path(
               app, AMI_TOOL_ARCHIVE_FAV_PATH, AMI_TOOL_ARCHIVE_FAV_MAX_FILE_SIZE, false, content)) {
            break;
        }

        bool removed = false;
        const char* cursor = furi_string_get_cstr(content);
        const char* line = NULL;
        size_t length = 0;
        while(ami_tool_pins_next_line(&cursor, &line, &length)) {
            bool matches_path = path_length > 0 && length == path_length &&
                                strncmp(line, path, length) == 0;
            if(matches_path || ami_tool_pins_is_legacy_favorite(line, length, id)) {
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

bool ami_tool_pins_delete_pinned_file(AmiToolApp* app, const char* path) {
    /* Only delete copies this app made in its own folder. */
    const size_t folder_length = strlen(AMI_TOOL_PINS_NFC_FOLDER);
    if(!app || !app->storage || !path ||
       strncmp(path, AMI_TOOL_PINS_NFC_FOLDER "/", folder_length + 1) != 0 ||
       strchr(path + folder_length + 1, '/') != NULL) {
        return true;
    }

    /*
     * The NFC app saves changes made during emulation to a .shd file beside the
     * .nfc and loads that first. It has to go too, or the next amiibo to get
     * this file name would emulate the old data.
     */
    FuriString* shadow = furi_string_alloc_set_str(path);
    bool ok = true;
    if(furi_string_end_with_str(shadow, ".nfc")) {
        furi_string_left(shadow, furi_string_size(shadow) - strlen(".nfc"));
        furi_string_cat_str(shadow, ".shd");
        FS_Error error = storage_common_remove(app->storage, furi_string_get_cstr(shadow));
        ok = (error == FSE_OK) || (error == FSE_NOT_EXIST);
    }
    furi_string_free(shadow);

    FS_Error error = storage_common_remove(app->storage, path);
    return ok && ((error == FSE_OK) || (error == FSE_NOT_EXIST));
}
