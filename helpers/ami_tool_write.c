/*
 * Writing the loaded dump to a physical tag. The worker thread waits for a blank
 * NTAG215, signs the dump for its UID and writes it page by page.
 */
#include "../ami_tool_i.h"

#include <nfc/nfc_poller.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a_poller.h>
#include <stdio.h>
#include <string.h>

#define AMI_TOOL_WRITE_COMPLETE_EVENT (1UL << 0)
#define AMI_TOOL_UID_COMPARE_LEN      (7U)
#define AMI_TOOL_REQUIRED_MAX_PAGE    (134U)

typedef struct {
    AmiToolApp* app;
    FuriThreadId thread_id;
    AmiToolWriteStatus status;
    MfUltralightError io_error;
    uint16_t failed_page;
} AmiToolCustomWriteContext;

const char* ami_tool_nfc_error_to_string(MfUltralightError error) {
    switch(error) {
    case MfUltralightErrorNone:
        return "No error";
    case MfUltralightErrorNotPresent:
        return "Tag lost";
    case MfUltralightErrorProtocol:
        return "Protocol error";
    case MfUltralightErrorAuth:
        return "Authentication failed";
    case MfUltralightErrorTimeout:
        return "Timed out";
    default:
        return "Unknown error";
    }
}

static const char* ami_tool_write_status_to_string(AmiToolWriteStatus status) {
    switch(status) {
    case AmiToolWriteStatusOk:
        return "Write completed.";
    case AmiToolWriteStatusInvalidArgs:
        return "Invalid write arguments.";
    case AmiToolWriteStatusNoTagData:
        return "No source tag data available.";
    case AmiToolWriteStatusNoUid:
        return "No cached UID available for matching.";
    case AmiToolWriteStatusOutOfRange:
        return "Source tag data does not include all required pages.";
    case AmiToolWriteStatusNotNtag215:
        return "Detected tag is not an NTAG215.";
    case AmiToolWriteStatusUidMismatch:
        return "Detected tag UID does not match cached UID.";
    case AmiToolWriteStatusIoError:
        return "NFC I/O error during write operation.";
    default:
        return "Unknown write status.";
    }
}

static bool
    ami_tool_write_uid_matches(AmiToolCustomWriteContext* ctx, MfUltralightPoller* poller) {
    furi_check(ctx);
    furi_check(poller);

    MfUltralightPageReadCommandData page_data = {};
    MfUltralightError error = mf_ultralight_poller_read_page(poller, 0, &page_data);
    if(error != MfUltralightErrorNone) {
        ctx->status = AmiToolWriteStatusIoError;
        ctx->io_error = error;
        return false;
    }

    uint8_t uid[AMI_TOOL_UID_COMPARE_LEN];
    uid[0] = page_data.page[0].data[0];
    uid[1] = page_data.page[0].data[1];
    uid[2] = page_data.page[0].data[2];
    uid[3] = page_data.page[1].data[0];
    uid[4] = page_data.page[1].data[1];
    uid[5] = page_data.page[1].data[2];
    uid[6] = page_data.page[1].data[3];

    return memcmp(uid, ctx->app->last_uid, AMI_TOOL_UID_COMPARE_LEN) == 0;
}

static bool ami_tool_write_page_or_fail(
    AmiToolCustomWriteContext* ctx,
    MfUltralightPoller* poller,
    uint16_t page) {
    furi_check(ctx);
    furi_check(poller);

    MfUltralightError error =
        mf_ultralight_poller_write_page(poller, (uint8_t)page, &ctx->app->tag_data->page[page]);
    if(error != MfUltralightErrorNone) {
        ctx->status = AmiToolWriteStatusIoError;
        ctx->io_error = error;
        ctx->failed_page = page;
        return false;
    }

    ctx->app->write_pages_done++;
    return true;
}

static NfcCommand ami_tool_write_custom_callback(NfcGenericEventEx event, void* context) {
    furi_check(context);
    furi_check(event.poller);
    furi_check(event.parent_event_data);

    AmiToolCustomWriteContext* ctx = context;
    MfUltralightPoller* poller = (MfUltralightPoller*)event.poller;
    Iso14443_3aPollerEvent* iso_event = (Iso14443_3aPollerEvent*)event.parent_event_data;

    if(iso_event->type == Iso14443_3aPollerEventTypeError) {
        ctx->status = AmiToolWriteStatusIoError;
        ctx->io_error = MfUltralightErrorProtocol;
        furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
        return NfcCommandStop;
    }

    if(iso_event->type != Iso14443_3aPollerEventTypeReady) {
        return NfcCommandContinue;
    }

    MfUltralightVersion version = {};
    MfUltralightError error = mf_ultralight_poller_read_version(poller, &version);
    if(error != MfUltralightErrorNone) {
        ctx->status = AmiToolWriteStatusIoError;
        ctx->io_error = error;
        furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
        return NfcCommandStop;
    }

    MfUltralightType type = mf_ultralight_get_type_by_version(&version);
    if(type != MfUltralightTypeNTAG215) {
        ctx->status = AmiToolWriteStatusNotNtag215;
        furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
        return NfcCommandStop;
    }

    if(!ami_tool_write_uid_matches(ctx, poller)) {
        if(ctx->status != AmiToolWriteStatusIoError) {
            ctx->status = AmiToolWriteStatusUidMismatch;
        }
        furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
        return NfcCommandStop;
    }

    for(uint16_t page = 4; page <= 129; page++) {
        if(!ami_tool_write_page_or_fail(ctx, poller, page)) {
            furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
            return NfcCommandStop;
        }
    }

    const uint16_t trailing_order[] = {134, 133, 3, 131, 132, 130, 2};
    for(size_t i = 0; i < COUNT_OF(trailing_order); i++) {
        if(!ami_tool_write_page_or_fail(ctx, poller, trailing_order[i])) {
            furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
            return NfcCommandStop;
        }
    }

    ctx->status = AmiToolWriteStatusOk;
    furi_thread_flags_set(ctx->thread_id, AMI_TOOL_WRITE_COMPLETE_EVENT);
    return NfcCommandStop;
}

static AmiToolWriteStatus ami_tool_write_custom_sequence(
    AmiToolApp* app,
    MfUltralightError* io_error,
    uint16_t* failed_page) {
    if(io_error) {
        *io_error = MfUltralightErrorNone;
    }
    if(failed_page) {
        *failed_page = UINT16_MAX;
    }

    if(!app || !app->nfc) {
        return AmiToolWriteStatusInvalidArgs;
    }
    if(!app->tag_data || !app->tag_data_valid) {
        return AmiToolWriteStatusNoTagData;
    }
    if(!app->last_uid_valid || app->last_uid_len < AMI_TOOL_UID_COMPARE_LEN) {
        return AmiToolWriteStatusNoUid;
    }
    if(app->tag_data->pages_total <= AMI_TOOL_REQUIRED_MAX_PAGE) {
        return AmiToolWriteStatusOutOfRange;
    }

    AmiToolCustomWriteContext context = {
        .app = app,
        .thread_id = furi_thread_get_current_id(),
        .status = AmiToolWriteStatusIoError,
        .io_error = MfUltralightErrorNone,
        .failed_page = UINT16_MAX,
    };

    NfcPoller* poller = nfc_poller_alloc(app->nfc, NfcProtocolMfUltralight);
    if(!poller) {
        return AmiToolWriteStatusIoError;
    }

    nfc_poller_start_ex(poller, ami_tool_write_custom_callback, &context);
    furi_thread_flags_wait(AMI_TOOL_WRITE_COMPLETE_EVENT, FuriFlagWaitAny, FuriWaitForever);
    furi_thread_flags_clear(AMI_TOOL_WRITE_COMPLETE_EVENT);

    nfc_poller_stop(poller);
    nfc_poller_free(poller);

    if(io_error) {
        *io_error = context.io_error;
    }
    if(failed_page) {
        *failed_page = context.failed_page;
    }

    return context.status;
}

/* NULL if the tag is factory fresh, otherwise why it cannot be written */
static const char* ami_tool_write_blank_check(const MfUltralightData* tag_data) {
    static const uint8_t capability_defaults[4] = {0xE1, 0x10, 0x3E, 0x00};
    static const uint8_t otp_defaults[4] = {0x03, 0x00, 0xFE, 0x00};
    static const uint8_t dynamic_lock_defaults[4] = {0x00, 0x00, 0x00, 0xBD};
    static const uint8_t cfg0_defaults[4] = {0x04, 0x00, 0x00, 0xFF};
    static const uint8_t cfg1_defaults[4] = {0x00, 0x05, 0x00, 0x00};
    static const uint8_t pwd_defaults[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    static const uint8_t zeros[4] = {0x00, 0x00, 0x00, 0x00};

    if(!tag_data || tag_data->type != MfUltralightTypeNTAG215 || tag_data->pages_total < 135) {
        return "Detected tag does not have enough pages.";
    }
    if(tag_data->page[2].data[1] != 0x48) {
        return "Detected tag has unexpected internal bytes.";
    }
    if((tag_data->page[2].data[2] != 0x00) || (tag_data->page[2].data[3] != 0x00)) {
        return "Detected tag has static lock bits set.";
    }
    if(memcmp(tag_data->page[3].data, capability_defaults, sizeof(capability_defaults)) != 0) {
        return "Detected tag has unexpected capability container bytes.";
    }
    if(memcmp(tag_data->page[4].data, otp_defaults, sizeof(otp_defaults)) != 0) {
        return "Detected tag OTP page is not blank.";
    }
    for(uint16_t page = 5; page <= 129; page++) {
        if(memcmp(tag_data->page[page].data, zeros, MF_ULTRALIGHT_PAGE_SIZE) != 0) {
            return "Detected tag already contains user data.";
        }
    }
    if(memcmp(tag_data->page[130].data, dynamic_lock_defaults, sizeof(dynamic_lock_defaults)) !=
       0) {
        return "Detected tag has dynamic lock bits set.";
    }
    if(memcmp(tag_data->page[131].data, cfg0_defaults, sizeof(cfg0_defaults)) != 0) {
        return "Detected tag has non-default RF config.";
    }
    if(memcmp(tag_data->page[132].data, cfg1_defaults, sizeof(cfg1_defaults)) != 0) {
        return "Detected tag has non-default access config.";
    }
    /* Password and PACK read as zeros on a real tag */
    if(memcmp(tag_data->page[133].data, pwd_defaults, sizeof(pwd_defaults)) != 0 &&
       memcmp(tag_data->page[133].data, zeros, sizeof(zeros)) != 0) {
        return "Detected tag password is not blank.";
    }
    if(memcmp(tag_data->page[134].data, zeros, sizeof(zeros)) != 0) {
        return "Detected tag PACK bytes are not blank.";
    }
    return NULL;
}

static void
    ami_tool_write_send_event(AmiToolApp* app, AmiToolCustomEvent event, const char* message) {
    if(message) {
        strncpy(app->write_result_message, message, sizeof(app->write_result_message) - 1);
        app->write_result_message[sizeof(app->write_result_message) - 1] = '\0';
    } else {
        app->write_result_message[0] = '\0';
    }
    view_dispatcher_send_custom_event(app->view_dispatcher, event);
}

int32_t ami_tool_write_worker(void* context) {
    AmiToolApp* app = context;
    if(app->write_cancel_requested) {
        ami_tool_write_send_event(app, AmiToolEventInfoWriteCancelled, "Write cancelled.");
        return 0;
    }

    MfUltralightData* target = mf_ultralight_alloc();
    if(!target) {
        ami_tool_write_send_event(
            app, AmiToolEventInfoWriteFailed, "Unable to allocate tag buffer.");
        return 0;
    }

    while(true) {
        if(app->write_cancel_requested) {
            ami_tool_write_send_event(app, AmiToolEventInfoWriteCancelled, "Write cancelled.");
            goto cleanup;
        }

        MfUltralightError error = mf_ultralight_poller_sync_read_card(app->nfc, target, NULL);
        if(error == MfUltralightErrorNone) {
            break;
        }
        if((error == MfUltralightErrorNotPresent) || (error == MfUltralightErrorTimeout)) {
            furi_delay_ms(100);
            continue;
        }

        char message[96];
        snprintf(
            message,
            sizeof(message),
            "Unable to read tag: %s",
            ami_tool_nfc_error_to_string(error));
        ami_tool_write_send_event(app, AmiToolEventInfoWriteFailed, message);
        goto cleanup;
    }

    if(target->type != MfUltralightTypeNTAG215) {
        ami_tool_write_send_event(
            app, AmiToolEventInfoWriteFailed, "Detected tag is not an NTAG215.");
        goto cleanup;
    }

    size_t target_uid_len = 0;
    const uint8_t* target_uid = mf_ultralight_get_uid(target, &target_uid_len);
    if(!target_uid || target_uid_len < 7) {
        ami_tool_write_send_event(app, AmiToolEventInfoWriteFailed, "Unable to read tag UID.");
        goto cleanup;
    }

    const char* blank_reason = ami_tool_write_blank_check(target);
    if(blank_reason) {
        ami_tool_write_send_event(app, AmiToolEventInfoWriteFailed, blank_reason);
        goto cleanup;
    }

    bool uid_matches = app->last_uid_valid && (app->last_uid_len >= 7) &&
                       (memcmp(app->last_uid, target_uid, 7) == 0);
    if(!uid_matches) {
        if(!ami_tool_info_rebuild_dump_for_uid(app, target_uid, target_uid_len)) {
            ami_tool_write_send_event(
                app,
                AmiToolEventInfoWriteFailed,
                "Failed to prepare Amiibo data. Install key_retail.bin and try again.");
            goto cleanup;
        }
    }

    /* From here on the tag is being modified, so Back must no longer abort */
    app->write_waiting_for_tag = false;
    if(app->write_cancel_requested) {
        ami_tool_write_send_event(app, AmiToolEventInfoWriteCancelled, "Write cancelled.");
        goto cleanup;
    }
    ami_tool_write_send_event(app, AmiToolEventInfoWriteStarted, NULL);

    MfUltralightError io_error = MfUltralightErrorNone;
    uint16_t failed_page = UINT16_MAX;
    AmiToolWriteStatus status = ami_tool_write_custom_sequence(app, &io_error, &failed_page);

    if(app->write_cancel_requested) {
        ami_tool_write_send_event(app, AmiToolEventInfoWriteCancelled, "Write cancelled.");
        goto cleanup;
    }

    if(status != AmiToolWriteStatusOk) {
        char message[96];
        if((status == AmiToolWriteStatusIoError) && (failed_page != UINT16_MAX)) {
            snprintf(
                message,
                sizeof(message),
                "Write failed at page %u: %s",
                failed_page,
                ami_tool_nfc_error_to_string(io_error));
        } else if(status == AmiToolWriteStatusIoError) {
            snprintf(
                message,
                sizeof(message),
                "Write failed: %s",
                ami_tool_nfc_error_to_string(io_error));
        } else {
            snprintf(message, sizeof(message), "%s", ami_tool_write_status_to_string(status));
        }
        ami_tool_write_send_event(app, AmiToolEventInfoWriteFailed, message);
        goto cleanup;
    }

    ami_tool_write_send_event(app, AmiToolEventInfoWriteSuccess, NULL);
cleanup:
    mf_ultralight_free(target);
    return 0;
}
