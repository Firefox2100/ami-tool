/*
 * The app's look: an inverted header bar over menus and info pages, and one
 * status screen for everything else. All calls are made from the app thread.
 */

#pragma once

#include <gui/view.h>

typedef enum {
    AmiToolLinkNone, /* No connection indicator */
    AmiToolLinkWaiting,
    AmiToolLinkConnected,
} AmiToolLink;

/* Header bar, drawn over another view in a ViewStack */
View* ami_tool_header_alloc(void);
/* The tag sits at the right, such as a page number, and may be NULL */
void ami_tool_header_set(View* view, const char* title, const char* tag);

/* Status screen: header, bold heading, wrapped body and a hint at the bottom */
typedef void (*AmiToolScreenOkCallback)(uint32_t event, void* context);

View* ami_tool_screen_alloc(AmiToolScreenOkCallback callback, void* context);
/* Any of heading, body and hint may be NULL. OK does nothing until set_ok */
void ami_tool_screen_show(
    View* view,
    const char* title,
    const char* heading,
    const char* body,
    const char* hint);
void ami_tool_screen_set_ok(View* view, uint32_t event);
void ami_tool_screen_set_title(View* view, const char* title);
/* Draws a bar between the heading and the body */
void ami_tool_screen_set_progress(View* view, size_t done, size_t total);
/* Stays through later calls to show */
void ami_tool_screen_set_link(View* view, AmiToolLink link);
