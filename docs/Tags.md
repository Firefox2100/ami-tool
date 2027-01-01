# Reading, writing and blank tags

## Reading a tag

Choose **Read** and hold an NTAG215 figure or card to the back of the Flipper. A successful read opens the [Amiibo page](Generating.md#the-amiibo-page), with the same actions as a generated one. Reading does not need the key file.

![Read](screenshots/read-menu.png)

If the tag is another type, or is moved during the read, the screen says so. Press **OK** to scan again.

## Writing a tag

From the actions menu, choose **Write to Tag** and hold a **blank** NTAG215 to the back of the Flipper.

![Write to Tag](screenshots/write-tag.png)

- Writing is permanent. The tag is locked as a real amiibo is, and cannot be rewritten as a blank one.
- A tag that has been written or locked before is refused, with the reason.
- The data is signed again for the UID of your tag, which needs the key file.
- **Back** cancels while the app waits for the tag. Once writing has started, keep the tag still until it finishes.

## Blank Tag Emulation

**Blank Tag Emulation** makes the Flipper act as an empty NTAG215, so another app or device can write an amiibo to it.

1. Choose **Blank Tag Emulation** on the Flipper.
2. In the writing app, write to the Flipper as you would to a blank tag.
3. When the app reports success, press **OK**. The Amiibo page opens, where you can save or emulate it.

![Blank tag](screenshots/blank-tag.png)

The Flipper firmware applies tag locks sooner than a real NTAG215 does. AmiTool holds the locks back until the writer has set them all, so that writers such as TagMo can finish.

## Feedback

Tag operations vibrate and blink: once with a green light for success, twice with red for failure. This covers reading, writing, a reader authenticating against an emulated amiibo, and data being written into one. A scan that never authenticates, such as a phone only reading the tag, is not detected.

Other actions only blink: generating, loading, saving, pinning, deleting and changing the UID. Your Flipper's vibration and LED settings apply.
