

# AmiTool

An Flipper Zero toolkit to work with NTAG215 tags with gaming consoles.

This project is usable but still in development. Ensure you back up all important data and avoid using it with another experimental setup to prevent damage or data loss.

## Features

- **Read** NTAG215 figures and cards, and see the character's name, series, type, release dates and the games that use it.
- **Emulate** the loaded tag, or **write** it to a blank NTAG215.
- **Generate** any character by name, by search or by game, and give a tag a new random UID.
- **Blank Tag Emulation**: let another app or device write an amiibo to the Flipper.
- **Bluetooth**: send an amiibo from TagMo and other apps that support Pixl.js or AmiLoop.
- **Save** dumps to the SD card, and **pin** favourites so they appear in the Flipper's Archive app.

Character data comes from [AmiiboAPI](https://amiiboapi.org/).

## Guides

- [Generating and using an amiibo](docs/Generating.md)
- [Reading, writing and blank tags](docs/Tags.md)
- [Saved files and pins](docs/Library.md)
- [Bluetooth](docs/Bluetooth.md), and the [BLE protocol](docs/BLE%20Protocol.md) for client authors
- [Development](docs/Development.md)

## Installation

This app is not yet available in the official Flipper Zero app store. Instead, you can install it manually by following these steps:

- Download the latest release from the [Releases](https://github.com/Firefox2100/ami-tool/releases) page.
- Copy the `ami_tool.fap` file to the NFC apps directory on your Flipper Zero's storage (usually located at `/apps/NFC/` in SD card).
- Restart your Flipper Zero to load the new app.

### Firmware compatibility
<!-- Adapted from PR #6 by savemosca. -->

Flipper apps are built against a specific firmware API version. Releases are built with the official release SDK. If your Flipper reports a mismatch such as `App: 87, FW: 88`, or you run custom firmware, build the app with [uFBT](https://github.com/flipperdevices/flipperzero-ufbt) using the SDK that matches your installed firmware.

## The key file

To generate, write or change the UID of an amiibo, you need a `key_retail.bin` file available in the app data directory (`/apps_data/ami_tool`). This file contains the necessary cryptographic keys to encrypt/decrypt and sign character data. It is legally Nintendo's intellectual property, and cannot be distributed with this project. You will need to obtain it yourself, for example by dumping it from a console you own that supports such functionality, or by finding it from other sources. We will not provide instructions on how to obtain this file, as doing so may violate Nintendo's terms of service or local laws, but there are plenty of guides online.

The key file must be exactly 160 bytes. The app checks its layout when loading it and reports an error for a wrong or corrupted file.

## Screenshots

![Main menu](docs/screenshots/main-menu.png) ![Generate menu](docs/screenshots/generate-menu.png) ![Character list](docs/screenshots/choose-character.png)

![Amiibo page](docs/screenshots/amiibo-info.png) ![Emulating](docs/screenshots/emulate-menu.png) ![Receiving over Bluetooth](docs/screenshots/bluetooth-receiving.png)

## Acknowledgments

- Thanks to the Flipper Zero community and developers for their continuous support and inspiration.
- The data used in this project comes from AmiiboAPI (https://amiiboapi.org/).
- The algorighms and methods for character data manipulation are based on research and contributions from various online communities dedicated to Amiibo reverse engineering. Including but not limited to:
  * [Reverse Engineering Nintendo Amiibo (NFC Toy)](https://kevinbrewster.github.io/Amiibo-Reverse-Engineering/), containing a very detailed analysis of the data structure.
  * [amiitool](https://github.com/socram8888/amiitool), a command-line tool for manipulating dumped data. Note that the data is in a different format of what this project uses, and it won't work with the data stored with this app.
  * [weebo](https://github.com/bettse/weebo), another flipper zero NTAG215 tool, which uses amiitool, confirming (for me personally) that the flipper zero can handle the cryptography involved in data manipulation.

## License and Disclaimer

This project and its source code is licensed under the GNU General Public License v3.0 (GPL-3.0). See the [LICENSE](LICENSE) file for details. By using this project, you agree to comply with the terms of the GPL-3.0 license.

The data files used in this project are sourced from AmiiboAPI (https://amiiboapi.com/), which is licensed under the [MIT License](https://github.com/N3evin/AmiiboAPI/blob/master/LICENSE). A copy of it is included in the files directory for inclusion in the release package.

This project is not affiliated with or endorsed by Nintendo, AmiiboAPI, or any other tools or libraries used or mentioned herein. The developers of this project do not encourage or condone the use of this project for any illegal activities, including but not limited to copyright infringement or unauthorized duplication of proprietary data. This project is intended for educational, research, and personal use only. Users are responsible for ensuring that their use of this project complies with all applicable laws and regulations.

In some jurisdictions, the use of radio equipment like the Flipper Zero may be subject to specific regulations. Users are responsible for ensuring that their use of the Flipper Zero and this project complies with all applicable laws and regulations in their jurisdiction.
