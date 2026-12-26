# AnTaSync

This fork can open and save databases in an AnTaSync vault. Files are encrypted on
the device, the AnTaSync server only stores ciphertext and never receives the key.

## Setup

1. In the AnTaSync app on a device that is already connected, add a new device. It shows a QR code and a text
   starting with `antasync1:`. It works once and for 15 minutes.
2. In Keepass2Android choose *Open file* (or *Create new database* > *Change location*) > *AnTaSync*.
3. Scan the code or paste the text, then choose the database.

The pairing code contains the key of the vault, so handle it like a password. AnTaSync needs Android 6 or later and is
not part of the Offline edition.

## Behavior

- When the file was changed on another device, Keepass2Android asks whether to synchronize or overwrite, as for other
  storage types. A change that it has not seen is never overwritten, saving fails instead and can be repeated.
- The credentials are encrypted with a key from the Android key store. After moving app data to another phone, pair again.
- If the server has an older state than before, for example after restoring a backup, Keepass2Android stops using it and
  keeps working with its local copy. If this device has newer changes, export your database first. To accept the older
  state, choose *Open file* > *AnTaSync*, select the vault and tap *Use server state*. Then lock and reopen the database
  to load it from the server again.
- To remove a vault, choose *Open file* > *AnTaSync* > *Remove a vault…*. This deletes its key and the token from this
  device, and signs the device off from the server. If the server can't be reached, or if this device was paired with a
  version that did not support this yet, also remove it from the list of devices in the AnTaSync app.
- Files whose metadata can't be decrypted are not shown. Keepass2Android warns about them and leaves them unchanged.
- AnTaSync has no empty folders: a new folder only appears on other devices once it contains a file.

## Code

- `src/AnTaSyncClient`: protocol and encryption, without Android dependencies.
- `src/AnTaSyncClient.Tests`: `dotnet test`. Uses a fake server, or a real one if `ANTASYNC_TEST_SERVER` and
  `ANTASYNC_TEST_SETUP_TOKEN` are set.
- `src/Kp2aBusinessLogic/Io/AnTaSyncFileStorage.cs` and `AnTaSyncAccountStore.cs`: connection to Keepass2Android.
