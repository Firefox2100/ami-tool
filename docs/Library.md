# Saved files and pins

## Saved files

**Save to Storage** writes the loaded amiibo to the NFC folder as `<ID>-<UID>.nfc`. It is an ordinary NFC file, so the Flipper's NFC app can open it too.

**Saved** on the main menu lists every amiibo dump in the NFC folder, including files you renamed, sorted by character name:

- Two files of the same character show the end of their UIDs.
- A renamed file shows the character name followed by the file name.
- Lists are pages of 12; press **Left** or **Right** to change page. Up to 256 files are listed, and a `+` after the page count means there are more.

![Saved files](screenshots/saved-menu.png)

### Deleting

Open a file and choose **Delete File** from its actions. This also removes the `.shd` file holding any game data written to it during emulation.

![Delete confirmation](screenshots/delete-confirm.png)

## Pins

Choose **Pin** in the actions menu to keep a character within reach. Pinning:

- adds it to **Generate > Pinned Amiibo**;
- saves a copy under the character's name in `/nfc/Amiibo Pins`;
- adds that copy to the **Favorites** tab of the Flipper's Archive app, so you can emulate it without opening AmiTool.

Characters that share a name are numbered (`Ken`, `Ken 2`, ...). Up to 32 can be pinned.

![Pinned Amiibo](screenshots/pinned-menu.png)

**Unpin** removes it from both lists and deletes the copy in `Amiibo Pins`, **including game data written to it** while emulating from Archive. Files made with Save to Storage are not touched.
