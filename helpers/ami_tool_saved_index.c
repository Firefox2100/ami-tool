/*
 * Index of the amiibo dumps in the NFC folder.
 *
 * Only the file name, amiibo ID and sort rank of each dump are kept. The rank is
 * the line number in amiibo_name.dat, which is already sorted by name, so no
 * display names need to be held in memory.
 */
#include "ami_tool_i.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define AMI_TOOL_SAVED_NAME_BUFFER 256
#define AMI_TOOL_SAVED_GROW_STEP 32U
/* Stop adding entries below this much free heap, so pages can still open */
#define AMI_TOOL_SAVED_HEAP_RESERVE (16U * 1024U)

static int8_t ami_tool_saved_hex_value(char ch) {
    if(ch >= '0' && ch <= '9') return ch - '0';
    if(ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if(ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Parses exactly 16 hex digits */
static bool ami_tool_saved_parse_id(const char* text, uint64_t* id) {
    uint64_t value = 0;
    for(size_t i = 0; i < AMI_TOOL_PIN_ID_LEN; i++) {
        int8_t digit = ami_tool_saved_hex_value(text[i]);
        if(digit < 0) return false;
        value = (value << 4) | (uint8_t)digit;
    }
    *id = value;
    return true;
}

/* Files written by this app are named <ID>-<UID>.nfc */
bool ami_tool_saved_is_generated_name(const char* file) {
    uint64_t id;
    return ami_tool_saved_parse_id(file, &id) && file[AMI_TOOL_PIN_ID_LEN] == '-';
}

typedef struct {
    uint8_t id[8];
    uint8_t found;
} AmiToolSavedFileContext;

static bool ami_tool_saved_read_page_bytes(const char* text, uint8_t out[4]) {
    for(size_t i = 0; i < 4; i++) {
        while(*text == ' ')
            text++;
        int8_t high = ami_tool_saved_hex_value(text[0]);
        int8_t low = (high >= 0) ? ami_tool_saved_hex_value(text[1]) : -1;
        if(low < 0) return false;
        out[i] = (uint8_t)((high << 4) | low);
        text += 2;
    }
    return true;
}

static bool ami_tool_saved_file_callback(void* context, size_t index, FuriString* line) {
    UNUSED(index);
    AmiToolSavedFileContext* ctx = context;
    const char* raw = furi_string_get_cstr(line);
    uint8_t bytes[4];

    if(strncmp(raw, "Device type: ", 13) == 0) {
        /* Give up early on cards that cannot be an NTAG215 */
        return strstr(raw, "NTAG") != NULL;
    }
    if(strncmp(raw, "Page 4: ", 8) == 0) {
        /* Every amiibo starts its user data with 0xA5 */
        return ami_tool_saved_read_page_bytes(raw + 8, bytes) && bytes[0] == 0xA5;
    }
    if(strncmp(raw, "Page 21: ", 9) == 0 && ami_tool_saved_read_page_bytes(raw + 9, ctx->id)) {
        ctx->found++;
    }
    if(strncmp(raw, "Page 22: ", 9) == 0) {
        if(ami_tool_saved_read_page_bytes(raw + 9, ctx->id + 4)) ctx->found++;
        return false;
    }
    return true;
}

/* Reads the amiibo ID out of a renamed dump */
static bool ami_tool_saved_read_id(Storage* storage, const char* path, uint64_t* id) {
    AmiToolSavedFileContext context = {0};
    if(!ami_tool_iterate_lines(storage, path, false, ami_tool_saved_file_callback, &context) ||
       context.found != 2) {
        return false;
    }
    uint64_t value = 0;
    for(size_t i = 0; i < sizeof(context.id); i++) {
        value = (value << 8) | context.id[i];
    }
    *id = value;
    return true;
}

static bool ami_tool_saved_index_add(AmiToolSavedIndex* index, const char* file, uint64_t id) {
    if(index->count >= AMI_TOOL_SAVED_MAX_ENTRIES ||
       memmgr_get_free_heap() < AMI_TOOL_SAVED_HEAP_RESERVE) {
        index->truncated = true;
        return false;
    }
    if(index->count == index->capacity) {
        size_t capacity = index->capacity + AMI_TOOL_SAVED_GROW_STEP;
        index->entries = realloc(index->entries, capacity * sizeof(AmiToolSavedEntry));
        index->capacity = capacity;
    }
    AmiToolSavedEntry* entry = &index->entries[index->count++];
    entry->id = id;
    entry->rank = UINT16_MAX;
    entry->file = strdup(file);
    return true;
}

static bool ami_tool_saved_rank_callback(void* context, size_t index, FuriString* line) {
    AmiToolSavedIndex* saved = context;
    const char* colon = strrchr(furi_string_get_cstr(line), ':');
    if(!colon) return true;

    const char* value = colon + 1;
    while(*value == ' ')
        value++;
    uint64_t id;
    if(!ami_tool_saved_parse_id(value, &id)) return true;

    for(size_t i = 0; i < saved->count; i++) {
        if(saved->entries[i].id == id) {
            saved->entries[i].rank = (uint16_t)index;
        }
    }
    return true;
}

static bool ami_tool_saved_entry_before(const AmiToolSavedEntry* a, const AmiToolSavedEntry* b) {
    if(a->rank != b->rank) return a->rank < b->rank;
    return strcmp(a->file, b->file) < 0;
}

static void ami_tool_saved_index_sort(AmiToolSavedIndex* index) {
    /* Insertion sort: the SDK does not export qsort and the list is short */
    for(size_t i = 1; i < index->count; i++) {
        AmiToolSavedEntry entry = index->entries[i];
        size_t position = i;
        while(position > 0 && ami_tool_saved_entry_before(&entry, &index->entries[position - 1])) {
            index->entries[position] = index->entries[position - 1];
            position--;
        }
        index->entries[position] = entry;
    }
}

void ami_tool_saved_index_free(AmiToolSavedIndex* index) {
    if(!index) return;
    for(size_t i = 0; i < index->count; i++) {
        free(index->entries[i].file);
    }
    free(index->entries);
    free(index);
}

/* Returns NULL if the NFC folder cannot be opened */
AmiToolSavedIndex* ami_tool_saved_index_build(AmiToolApp* app) {
    furi_assert(app);

    File* dir = storage_file_alloc(app->storage);
    if(!storage_dir_open(dir, AMI_TOOL_NFC_FOLDER)) {
        storage_file_free(dir);
        return NULL;
    }

    AmiToolSavedIndex* index = malloc(sizeof(AmiToolSavedIndex));
    *index = (AmiToolSavedIndex){0};
    /* On the heap: the app stack is only 2 KB */
    char* name = malloc(AMI_TOOL_SAVED_NAME_BUFFER);
    FuriString* path = furi_string_alloc();
    FileInfo info;

    while(storage_dir_read(dir, &info, name, AMI_TOOL_SAVED_NAME_BUFFER)) {
        size_t length = strlen(name);
        if(file_info_is_dir(&info) || length <= 4 || name[0] == '.' ||
           strcasecmp(name + length - 4, ".nfc") != 0) {
            continue;
        }

        uint64_t id;
        if(ami_tool_saved_is_generated_name(name)) {
            ami_tool_saved_parse_id(name, &id);
        } else {
            furi_string_printf(path, "%s/%s", AMI_TOOL_NFC_FOLDER, name);
            if(!ami_tool_saved_read_id(app->storage, furi_string_get_cstr(path), &id)) {
                continue;
            }
        }

        if(!ami_tool_saved_index_add(index, name, id)) {
            break;
        }
    }

    furi_string_free(path);
    free(name);
    storage_dir_close(dir);
    storage_file_free(dir);

    if(index->count > 0) {
        ami_tool_iterate_lines(
            app->storage,
            APP_ASSETS_PATH("amiibo_name.dat"),
            true,
            ami_tool_saved_rank_callback,
            index);
        ami_tool_saved_index_sort(index);
    }

    return index;
}

/* Deletes a dump and its shadow file, then drops it from the index */
bool ami_tool_saved_index_delete(AmiToolApp* app, AmiToolSavedIndex* index, size_t position) {
    if(!app || !index || position >= index->count) {
        return false;
    }

    const char* file = index->entries[position].file;
    FuriString* path = furi_string_alloc_printf("%s/%s", AMI_TOOL_NFC_FOLDER, file);
    FS_Error error = storage_common_remove(app->storage, furi_string_get_cstr(path));
    bool deleted = (error == FSE_OK) || (error == FSE_NOT_EXIST);

    if(deleted) {
        /* The NFC app would otherwise keep the data written during emulation */
        furi_string_left(path, furi_string_size(path) - strlen(".nfc"));
        furi_string_cat_str(path, ".shd");
        storage_common_remove(app->storage, furi_string_get_cstr(path));

        free(index->entries[position].file);
        memmove(
            &index->entries[position],
            &index->entries[position + 1],
            (index->count - position - 1) * sizeof(AmiToolSavedEntry));
        index->count--;
    }

    furi_string_free(path);
    return deleted;
}
