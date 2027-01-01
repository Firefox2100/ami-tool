#include "ami_tool_i.h"

#define AMI_TOOL_LINES_READ_BUFFER 64

/* Streams a text file one line at a time, so no file is ever held in memory. */
bool ami_tool_iterate_lines(
    Storage* storage,
    const char* path,
    bool skip_header,
    AmiToolLineCallback callback,
    void* context) {
    if(!storage || !path || !callback) {
        return false;
    }

    File* file = storage_file_alloc(storage);
    if(!file) {
        return false;
    }

    FuriString* line = furi_string_alloc();
    bool success = false;

    if(storage_file_open(file, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        /* An asset header ends at the first blank line */
        bool in_data_section = !skip_header;
        size_t line_index = 0;
        bool keep_reading = true;
        uint8_t buffer[AMI_TOOL_LINES_READ_BUFFER];

        while(keep_reading) {
            size_t read = storage_file_read(file, buffer, sizeof(buffer));
            if(read == 0) break;

            for(size_t i = 0; i < read; i++) {
                char ch = (char)buffer[i];
                if(ch == '\r') {
                    continue;
                }
                if(ch == '\n') {
                    if(in_data_section) {
                        if(!furi_string_empty(line)) {
                            keep_reading = callback(context, line_index, line);
                            line_index++;
                        }
                    } else if(furi_string_empty(line)) {
                        in_data_section = true;
                    }
                    furi_string_reset(line);
                    if(!keep_reading) break;
                } else {
                    furi_string_push_back(line, ch);
                }
            }
        }

        if(keep_reading && in_data_section && !furi_string_empty(line)) {
            callback(context, line_index, line);
        }

        success = true;
        storage_file_close(file);
    }

    furi_string_free(line);
    storage_file_free(file);
    return success;
}
