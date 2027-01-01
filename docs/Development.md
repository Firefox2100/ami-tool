# Development

## Building

Build with [uFBT](https://github.com/flipperdevices/flipperzero-ufbt), using the SDK that matches your firmware:

```sh
ufbt          # build dist/ami_tool.fap
ufbt launch   # build, install over USB and run
ufbt format   # apply the Flipper code style
```

## Layout

| Path | Contents |
|---|---|
| `ami_tool.c`, `ami_tool_i.h` | App lifetime, key file, event routing and shared types |
| `scenes/` | One file per main menu entry |
| `helpers/ami_tool_info.c` | The Amiibo page and its actions |
| `helpers/ami_tool_usage.c` | Usage info pages |
| `helpers/ami_tool_tag.c` | The tag in memory: building dumps, UID and password |
| `helpers/ami_tool_write.c` | Writing to a physical tag |
| `helpers/ami_tool_amiibo.c` | Amiibo key derivation, encryption and signing |
| `helpers/ami_tool_screen.c`, `ami_tool_ui.c` | Title bar, status screen and feedback |
| `helpers/ble_nus.c`, `ami_tool_bt_protocol.c` | Bluetooth service and upload protocols |
| `helpers/ami_tool_saved_index.c`, `ami_tool_pins.c` | Saved files and pins |
| `helpers/ami_tool_lines.c` | Line-by-line file reading |
| `files/` | Character and game data, installed as app assets |

## Memory

The Flipper has little free heap, and the app's own code takes part of it.

- Read data files a line at a time; never load one whole.
- Allocate what only one scene needs in its `on_enter`, and free it in `on_exit`.
- The app stack is 2 KB, so large buffers go on the heap.

## Screens

Use `ami_tool_ui_menu`, `ami_tool_ui_info`, `ami_tool_ui_status` and `ami_tool_ui_message` so that pages look alike. A message is `"Heading\nDetails"`.

## Asset data

The files in `files/` are generated from [AmiiboAPI](https://amiiboapi.org/) by `amiibo_api_to_assets.py`, and a workflow updates them. `python tests/check_assets.py` checks them.
