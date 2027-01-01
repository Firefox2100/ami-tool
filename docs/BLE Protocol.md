# BLE Protocol for AmiTool

This document describes the Bluetooth Low Energy (BLE) protocol used by AmiTool to communicate with a host device. For using it with an existing app, see the [Bluetooth guide](Bluetooth.md).

All values are hexadecimal bytes. The implementation is in `helpers/ble_nus.c` (the service) and `helpers/ami_tool_bt_protocol.c` (the messages).

## Service

Opening **Bluetooth** in AmiTool replaces the Flipper's own BLE profile with the Nordic UART Service (NUS) until you leave the screen. The firmware does not support running both.

| Role | UUID |
|---|---|
| Service | `6e400001-b5a3-f393-e0a9-e50e24dcca9e` |
| Host to Flipper (write, write without response) | `6e400002-b5a3-f393-e0a9-e50e24dcca9e` |
| Flipper to host (notify) | `6e400003-b5a3-f393-e0a9-e50e24dcca9e` |

The device advertises as `Pixl ` (with the trailing space) and needs no pairing. Do not pair it from the host's Bluetooth settings: requests to pair are ignored. The 128 bit service UUID leaves room for only five characters of name.

Each write is one message of up to 244 bytes. Replies are up to 32 bytes. Wait for the reply before sending the next message. A message that matches no protocol gets no reply.

## AmiTool commands

| Function | Sent                 | Size | Response    | Size | Description                                     |
| -------- | -------------------- | ---- | ----------- | ---- | ----------------------------------------------- |
| Generate | A2 B0 + Character ID | 10   | B0 A2       | 2    | Generate and emulate the character with this ID. Needs `key_retail.bin`. No reply on failure. |
| Get UID  | A2 B1                | 2    | B1 A2 + UID | 9    | Get the UID of the tag currently in memory      |
| Get UID  | A2 B1                | 2    | B1 A2 00    | 3    | No tag in memory                                |

## Dump upload, Pixl.js style

A message is `command, status, chunk (2 bytes), data`. Requests have status 0. A reply status of 0 means success.

| Command | Sent | Reply |
|---|---|---|
| Version `01` | `01 00 00 00` | `01 00 00 00`, 2 byte length, text |
| Open `12` | path length, path, mode | `12 00 00 00` + file ID |
| Write `15` | file ID, data | `15 00 00 00` for every chunk |
| Close `13` | file ID | `13 00 00 00`, and the dump is emulated |

The dump is 532 or 540 bytes. The path is ignored. Other file commands are answered with status 1.

Unlike real Pixl.js, which replies only to the last write, every chunk is answered because TagMo waits for it.

## Dump upload, AmiLoop style

A frame is `02, length, payload, checksum, 03`. The checksum is the XOR of the length and payload.

| Function | Payload sent | Reply payload |
|---|---|---|
| Version | `89` | `AmiLoop_FW_V1.0.7` |
| Write | `87`, last flag, frame index, up to 128 bytes | `00` |
| Set mode, reset | `8A mode`, `8F` | `00` (ignored) |

Frames are numbered from 0. The dump is emulated after the frame marked last. A reply payload of `01` means an error.

## Limits

- A dump is held in memory only; nothing is saved to the SD card.
- A disconnect drops an unfinished upload. A tag already being emulated stays up.
