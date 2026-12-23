# LOCKBOX

A standalone Flipper Zero authenticator project targeting **Unleashed firmware**.

## Current status

- Six-digit TOTP generation (SHA-1, 30-second period).
- Multiple accounts with manual setup-key entry.
- Encrypted account database using AES-256-GCM.
- PIN-based unlock and persistence across restarts.
- Local PC helper for decoding standard TOTP QR codes.

This is still an experimental personal project, not an independently audited password manager or certified security key. Keep recovery codes and a separate sign-in method for every important account.

## TOTP QR setup helper

The Flipper Zero has no built-in camera, so QR decoding happens locally on your PC. The helper does not make network requests or save the decoded secret. It displays the account name and Base32 secret so you can enter them into LOCKBOX.

Install Python and OpenCV:

```powershell
py -m pip install opencv-python
```

Decode a QR image:

```powershell
py tools/qr_reader.py --image .\authenticator-qr.png
```

Or use a connected webcam:

```powershell
py tools/qr_reader.py --camera 0
```

Only standard TOTP QR codes using SHA-1, six digits, and a 30-second period are accepted. The decoded secret is printed in the terminal. Treat it like a password, avoid screenshots or recordings, and clear the terminal after entering it into LOCKBOX.

## U2F security key

LOCKBOX now contains the ZeroFIDO USB FIDO implementation as a private library inside the
same FAP. Selecting **U2F Security Key** stops and releases the LOCKBOX interface, runs the
FIDO module in-process, and returns to a locked LOCKBOX screen when the module exits.

The integrated module supports USB HID, legacy U2F and FIDO2. Its credential store and PIN
state are separate from the encrypted LOCKBOX TOTP vault. Automatic approval is disabled.
The TOTP vault is relocked when returning from the FIDO module.

This integration is experimental until the Unleashed build succeeds and USB registration and
authentication have been tested on a physical Flipper Zero. Keep backup sign-in methods and
do not rely on an untested security key for an important account.

Upstream implementation: [ZeroFIDO](https://github.com/MinorGlitch/zerofido), Copyright
(C) 2026 Alex Stoyanov, GPL-3.0-or-later. See `THIRD_PARTY_NOTICES.md`.


## Security notes and known limitations

- The encrypted database uses AES-256-GCM with a key derived from the PIN/passphrase using PBKDF2-HMAC-SHA256.
- There is no PIN recovery. Keep account recovery codes somewhere separate and secure.
- PIN derivation currently runs synchronously and may temporarily make the interface unresponsive on slower devices. Background derivation and stronger retry handling remain planned.
- PIN entry is not a substitute for a hardware-backed secure element. Protect the Flipper and its microSD card.
- Do not commit authenticator secrets, recovery codes, vault exports, or device keys.
- A six-digit TOTP code is time-sensitive and should be treated as a password.
- The QR helper displays secrets in the local terminal; it does not transfer them directly to the Flipper.

## Build for Unleashed

Install Python 3.8+ and uFBT, then configure the Unleashed SDK:

```powershell
py -m pip install --upgrade ufbt
ufbt update --index-url=https://up.unleashedflip.com/directory.json --channel=dev
ufbt
```

The resulting application package is written to `dist/`.

The GitHub Actions workflow builds the app on pushes and pull requests and uploads the FAP as a workflow artifact.

## Install

Copy the generated `.fap` file to the Flipper microSD card under:

```
/apps/Tools/
```

Then open **Apps → Tools → Lockbox**.

## License

MIT. See [LICENSE](LICENSE).


## FIDO/U2F integration

LOCKBOX vendors ZeroFIDO as a pinned Git submodule under `lib/zerofido`, built as a
private library inside the LOCKBOX FAP. ZeroFIDO is Copyright (C) 2026 Alex Stoyanov and
licensed under GPL-3.0-or-later. See `THIRD_PARTY_NOTICES.md` and the vendored source
licence. The USB-only profile is used; NFC and automatic request approval are disabled.

The FIDO module has its own credential store and PIN state, separate from the encrypted
LOCKBOX TOTP vault. Returning from FIDO relocks the TOTP vault. This integration remains
experimental until CI and physical-device USB tests pass.
