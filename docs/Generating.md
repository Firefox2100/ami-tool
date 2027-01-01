# Generating Amiibo

**Generate** builds the data for a character from its ID, without a physical figure or card. The result has a random UID and no owner or game data.

Generating needs `key_retail.bin` in `apps_data/ami_tool` on the SD card. See [the key file](../README.md#the-key-file).

![Generate menu](screenshots/generate-menu.png)

## Finding a character

| Menu entry | What it lists |
|---|---|
| Pinned Amiibo | The characters you pinned. See [Saved files and pins](Library.md#pins). |
| Select by Name | Every character, sorted by name. |
| Search by Name | Characters whose name contains what you type. Case does not matter, and `_` stands for a space. |
| Select by Games | A platform (3DS, Wii U, Switch, Switch 2), then a game, then the characters it accepts. |

![Platforms](screenshots/choose-platform.png) ![Games](screenshots/choose-game.png) ![Characters](screenshots/choose-character.png)

Long lists are split into pages of 32, with the page number in the title bar. Press **Left** or **Right** to jump a page.

## The Amiibo page

Choosing a character generates it and shows its name, UID, ID, series, type and release dates. Use **Up** and **Down** to scroll, and **OK** for the actions.

![Amiibo page](screenshots/amiibo-info.png) ![Actions](screenshots/actions-menu.png)

| Action | What it does |
|---|---|
| Emulate | Acts as the tag. Hold the back of the Flipper to the reader, and press **Back** to stop. |
| Usage Info | Lists the games that use this amiibo, one per page, and whether each writes to it. |
| Change UID | Gives the tag a new random UID and signs it again. Needs the key file. |
| Write to Tag | [Writes it to a physical tag](Tags.md#writing-a-tag). |
| Save to Storage | [Saves it to the NFC folder](Library.md#saved-files). |
| Pin / Unpin | [Keeps it within reach](Library.md#pins). |

![Emulating](screenshots/emulate-menu.png) ![Usage info](screenshots/usage-info.png)
