/*
 * The amiibo data format: key derivation, encryption, signing and UID handling
 * on an NTAG215 dump.
 */
#pragma once

#include <stdint.h>
#include <nfc/protocols/mf_ultralight/mf_ultralight.h>

typedef enum {
    RfidxStatusOk = 0,
    RfidxStatusDrngError,
    RfidxStatusAmiiboHmacError,
    RfidxStatusArgumentError,
} RfidxStatus;

/* The layout of key_retail.bin */
#pragma pack(push, 1)
typedef struct {
    uint8_t hmacKey[16];
    char typeString[14];
    uint8_t rfu;
    uint8_t magicBytesSize;
    uint8_t magicBytes[16];
    uint8_t xorTable[32];
} DumpedKeySingle;

typedef struct {
    DumpedKeySingle data;
    DumpedKeySingle tag;
} DumpedKeys;
#pragma pack(pop)

typedef struct {
    uint8_t aesKey[16];
    uint8_t aesIV[16];
    uint8_t hmacKey[16];
} DerivedKey;

RfidxStatus amiibo_derive_key(
    const DumpedKeySingle* input_key,
    const MfUltralightData* tag_data,
    DerivedKey* derived_key);
/* Encrypts or decrypts, as the cipher is symmetric */
RfidxStatus amiibo_cipher(const DerivedKey* data_key, MfUltralightData* tag_data);
RfidxStatus amiibo_sign_payload(
    const DerivedKey* tag_key,
    const DerivedKey* data_key,
    MfUltralightData* tag_data);
/* A fresh, unsigned dump for the 8 byte amiibo ID with a random UID */
RfidxStatus amiibo_generate(const uint8_t* uuid, MfUltralightData* tag_data);
/* A factory-fresh NTAG215 for other apps to write to */
RfidxStatus amiibo_prepare_blank_tag(MfUltralightData* tag_data);
RfidxStatus amiibo_change_uid(MfUltralightData* tag_data);
RfidxStatus amiibo_set_uid(MfUltralightData* tag_data, const uint8_t* uid, size_t uid_len);
/* Makes the UID, ATQA and SAK the listener answers with match the dump */
void amiibo_configure_rf_interface(MfUltralightData* tag_data);
