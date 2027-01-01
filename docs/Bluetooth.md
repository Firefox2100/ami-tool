# Bluetooth

A phone or computer can send an amiibo to the Flipper, which emulates it straight away. AmiTool speaks the protocols of the Pixl.js and AmiLoop devices, so apps that support those work with it.

## Using TagMo

1. On the Flipper, choose **Bluetooth**.
2. In TagMo, open its Bluetooth menu and connect to **Pixl**.
3. Send an amiibo. The Flipper shows the progress, then the character it is emulating.

![Waiting](screenshots/bluetooth-waiting.png) ![Receiving](screenshots/bluetooth-receiving.png) ![Emulating](screenshots/bluetooth-emulating.png)

The dot in the title bar is filled while a host is connected. The emulated tag stays up if the host disconnects. Press **Back** to leave, which also restores the Flipper's normal Bluetooth.

## If it does not connect

- Do **not** pair the Flipper in your phone's Bluetooth settings. No pairing is needed, and pairing requests are ignored. If you paired it already, remove it there.
- If the app lists the device but loses the connection, remove any old pairing and restart the app.
- If an upload never starts, force-stop the app and connect again.
- The Flipper's own mobile app cannot connect while this screen is open.

To write your own client, see the [BLE protocol](BLE%20Protocol.md).
