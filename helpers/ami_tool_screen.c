#include "ami_tool_screen.h"

#include <stdio.h>
#include <string.h>

#include <furi.h>
#include <gui/elements.h>

#define AMI_TOOL_HEADER_HEIGHT     (13)
#define AMI_TOOL_SCREEN_TEXT_WIDTH (124)
#define AMI_TOOL_SCREEN_LINE       (10)

typedef struct {
    char title[32];
    char tag[12];
} AmiToolHeaderModel;

typedef struct {
    char title[24];
    char heading[40];
    char body[160];
    char hint[32];
    uint32_t ok_event; /* 0 when OK does nothing */
    uint16_t done;
    uint16_t total; /* 0 without a progress bar */
    AmiToolLink link;
    AmiToolScreenOkCallback callback;
    void* context;
} AmiToolScreenModel;

static void
    ami_tool_draw_header(Canvas* canvas, const char* title, const char* tag, AmiToolLink link) {
    canvas_set_color(canvas, ColorBlack);
    canvas_draw_box(canvas, 0, 0, 128, AMI_TOOL_HEADER_HEIGHT);
    canvas_set_color(canvas, ColorWhite);

    /* What sits on the right decides how much room the title has */
    int32_t right = 125;
    canvas_set_font(canvas, FontSecondary);
    if(link != AmiToolLinkNone) {
        /* A filled dot for a connected host, a ring while waiting for one */
        if(link == AmiToolLinkConnected) {
            canvas_draw_disc(canvas, 121, 6, 3);
        } else {
            canvas_draw_circle(canvas, 121, 6, 3);
        }
        const char* text = (link == AmiToolLinkConnected) ? "Linked" : "Waiting";
        canvas_draw_str_aligned(canvas, 114, 10, AlignRight, AlignBottom, text);
        right = 114 - canvas_string_width(canvas, text);
    } else if(tag && tag[0]) {
        canvas_draw_str_aligned(canvas, right, 10, AlignRight, AlignBottom, tag);
        right -= canvas_string_width(canvas, tag);
    }

    FuriString* text = furi_string_alloc_set(title);
    canvas_set_font(canvas, FontPrimary);
    elements_string_fit_width(canvas, text, right - 6);
    canvas_draw_str(canvas, 3, 10, furi_string_get_cstr(text));
    furi_string_free(text);

    canvas_set_color(canvas, ColorBlack);
}

static void ami_tool_header_draw(Canvas* canvas, void* model_context) {
    const AmiToolHeaderModel* model = model_context;
    ami_tool_draw_header(canvas, model->title, model->tag, AmiToolLinkNone);
}

View* ami_tool_header_alloc(void) {
    View* view = view_alloc();
    view_allocate_model(view, ViewModelTypeLocking, sizeof(AmiToolHeaderModel));
    view_set_draw_callback(view, ami_tool_header_draw);
    return view;
}

void ami_tool_header_set(View* view, const char* title, const char* tag) {
    with_view_model(
        view,
        AmiToolHeaderModel * model,
        {
            snprintf(model->title, sizeof(model->title), "%s", title ? title : "");
            snprintf(model->tag, sizeof(model->tag), "%s", tag ? tag : "");
        },
        true);
}

static void ami_tool_screen_draw_centered(Canvas* canvas, int32_t y, const char* text) {
    FuriString* line = furi_string_alloc_set(text);
    elements_string_fit_width(canvas, line, AMI_TOOL_SCREEN_TEXT_WIDTH);
    canvas_draw_str_aligned(canvas, 64, y, AlignCenter, AlignBottom, furi_string_get_cstr(line));
    furi_string_free(line);
}

/* Centred text wrapped at spaces; a newline always starts a new line */
static void
    ami_tool_screen_draw_wrapped(Canvas* canvas, int32_t y, int32_t bottom, const char* text) {
    FuriString* line = furi_string_alloc();
    FuriString* candidate = furi_string_alloc();

    while(*text && y <= bottom) {
        const char* end = text + strcspn(text, " \n");
        furi_string_set(candidate, line);
        if(!furi_string_empty(candidate)) furi_string_push_back(candidate, ' ');
        for(const char* c = text; c < end; c++) {
            furi_string_push_back(candidate, *c);
        }

        if(!furi_string_empty(line) &&
           canvas_string_width(canvas, furi_string_get_cstr(candidate)) >
               AMI_TOOL_SCREEN_TEXT_WIDTH) {
            ami_tool_screen_draw_centered(canvas, y, furi_string_get_cstr(line));
            y += AMI_TOOL_SCREEN_LINE;
            furi_string_reset(line);
            continue;
        }

        /* A word wider than the screen, such as a file name, is split */
        if(furi_string_empty(line) &&
           canvas_string_width(canvas, furi_string_get_cstr(candidate)) >
               AMI_TOOL_SCREEN_TEXT_WIDTH) {
            while(canvas_string_width(canvas, furi_string_get_cstr(candidate)) >
                  AMI_TOOL_SCREEN_TEXT_WIDTH) {
                furi_string_left(candidate, furi_string_size(candidate) - 1);
            }
            ami_tool_screen_draw_centered(canvas, y, furi_string_get_cstr(candidate));
            y += AMI_TOOL_SCREEN_LINE;
            text += furi_string_size(candidate);
            continue;
        }

        furi_string_set(line, candidate);
        text = end;
        if(*text == '\n') {
            ami_tool_screen_draw_centered(canvas, y, furi_string_get_cstr(line));
            y += AMI_TOOL_SCREEN_LINE;
            furi_string_reset(line);
        }
        if(*text) text++;
    }

    if(!furi_string_empty(line) && y <= bottom) {
        ami_tool_screen_draw_centered(canvas, y, furi_string_get_cstr(line));
    }

    furi_string_free(candidate);
    furi_string_free(line);
}

static void ami_tool_screen_draw(Canvas* canvas, void* model_context) {
    const AmiToolScreenModel* model = model_context;

    canvas_clear(canvas);
    ami_tool_draw_header(canvas, model->title, NULL, model->link);

    int32_t y = 25;
    if(model->heading[0]) {
        canvas_set_font(canvas, FontPrimary);
        ami_tool_screen_draw_centered(canvas, y, model->heading);
        y += 12;
    }

    canvas_set_font(canvas, FontSecondary);
    if(model->total) {
        float progress = (float)model->done / model->total;
        elements_progress_bar(canvas, 8, y - 6, 112, MIN(progress, 1.0f));
        y += 16;
    }

    const bool has_hint = model->hint[0] != '\0';
    ami_tool_screen_draw_wrapped(canvas, y, has_hint ? 52 : 63, model->body);
    if(has_hint) {
        ami_tool_screen_draw_centered(canvas, 63, model->hint);
    }
}

/* The view is its own context, so that view_free is all it takes to release it */
static bool ami_tool_screen_input(InputEvent* event, void* context) {
    View* view = context;
    if(event->key != InputKeyOk || event->type != InputTypeShort) {
        return false;
    }

    uint32_t ok_event = 0;
    AmiToolScreenOkCallback callback = NULL;
    void* callback_context = NULL;
    with_view_model(
        view,
        AmiToolScreenModel * model,
        {
            ok_event = model->ok_event;
            callback = model->callback;
            callback_context = model->context;
        },
        false);
    if(!ok_event) {
        return false;
    }
    callback(ok_event, callback_context);
    return true;
}

View* ami_tool_screen_alloc(AmiToolScreenOkCallback callback, void* context) {
    View* view = view_alloc();
    view_allocate_model(view, ViewModelTypeLocking, sizeof(AmiToolScreenModel));
    view_set_context(view, view);
    view_set_draw_callback(view, ami_tool_screen_draw);
    view_set_input_callback(view, ami_tool_screen_input);
    with_view_model(
        view,
        AmiToolScreenModel * model,
        {
            model->callback = callback;
            model->context = context;
        },
        false);
    return view;
}

void ami_tool_screen_show(
    View* view,
    const char* title,
    const char* heading,
    const char* body,
    const char* hint) {
    with_view_model(
        view,
        AmiToolScreenModel * model,
        {
            snprintf(model->title, sizeof(model->title), "%s", title ? title : "");
            snprintf(model->heading, sizeof(model->heading), "%s", heading ? heading : "");
            snprintf(model->body, sizeof(model->body), "%s", body ? body : "");
            snprintf(model->hint, sizeof(model->hint), "%s", hint ? hint : "");
            model->ok_event = 0;
            model->done = 0;
            model->total = 0;
        },
        true);
}

void ami_tool_screen_set_ok(View* view, uint32_t event) {
    with_view_model(view, AmiToolScreenModel * model, { model->ok_event = event; }, false);
}

void ami_tool_screen_set_title(View* view, const char* title) {
    with_view_model(
        view,
        AmiToolScreenModel * model,
        { snprintf(model->title, sizeof(model->title), "%s", title); },
        true);
}

void ami_tool_screen_set_progress(View* view, size_t done, size_t total) {
    with_view_model(
        view,
        AmiToolScreenModel * model,
        {
            model->done = done;
            model->total = total;
        },
        true);
}

void ami_tool_screen_set_link(View* view, AmiToolLink link) {
    with_view_model(view, AmiToolScreenModel * model, { model->link = link; }, true);
}
