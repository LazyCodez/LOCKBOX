# LOCKBOX

**A standalone authenticator and USB security-key app for Flipper Zero.**

LOCKBOX brings time-based one-time passwords (TOTP) and USB FIDO authentication together in one app, with a PIN-protected encrypted vault for your authenticator accounts.

<p align="center">
  <strong>Flipper Zero · Unleashed firmware · TOTP + U2F</strong>
</p>

> [!IMPORTANT]
> LOCKBOX is a community project and has not had an independent security audit. It is not a replacement for a dedicated, audited password manager or security key. Keep recovery codes and another sign-in method for important accounts.

> [!WARNING]
> **Disconnect the Flipper Zero from your PC before opening LOCKBOX.** LOCKBOX can run out of RAM and fail to start if the USB cable is connected when the app launches. Unplug the cable, open LOCKBOX, and only reconnect when the app has loaded. This is a current workaround for the USB-connected startup issue.

## Features

| Feature | Details |
| --- | --- |
| TOTP codes | Six-digit codes using SHA-1 and a 30-second period |
| Multiple accounts | Store multiple authenticator and password entries |
| Encrypted vault | TOTP secrets, usernames and passwords encrypted with AES-256-GCM |
| PIN protection | PIN/passphrase-derived key using PBKDF2-HMAC-SHA256 |
| Persistent storage | Encrypted vault remains available after restarting the Flipper |
| USB security key | Integrated ZeroFIDO implementation for USB HID FIDO authentication |
| Vault relocking | Returning from the FIDO module returns LOCKBOX to its locked screen |
| Password manager | Password-only, TOTP-only, and combined password + TOTP entries |
| USB keyboard typing | Deliberately type a saved username or password over USB HID |
| Bluetooth keyboard typing | Pair the Flipper as a BLE HID keyboard and type credentials wirelessly |\n| Bluetooth keyboard typing | Pair the Flipper as a BLE HID keyboard and type credentials wirelessly |
| QR setup helper | Decode standard authenticator QR codes locally on a Windows/Linux PC |

The FIDO module has its own credential storage and PIN state. These are separate from the LOCKBOX TOTP vault.

## Requirements

- Flipper Zero
- Unleashed firmware
- microSD card installed in the Flipper
- A computer for copying the app and, optionally, using the QR setup helper

The Flipper Zero does not have a built-in camera. QR codes must be decoded on your computer before you enter the secret into LOCKBOX.

## Install

1. Download the latest LOCKBOX `.fap` package from the project's [Releases](https://github.com/LazyCodez/LOCKBOX/releases). If a release is not published yet, use the successful build artifact linked from [GitHub Actions](https://github.com/LazyCodez/LOCKBOX/actions).
2. Connect the Flipper's microSD card to your computer, or use qFlipper to transfer the file.
3. Copy `lockbox.fap` into:

   ```
   /apps/Tools/
   ```

4. Safely eject the card or disconnect qFlipper.
5. On the Flipper, open **Apps → Tools → LOCKBOX**.

Do not delete or overwrite your existing LOCKBOX data files when updating the app. Back up your encrypted vault before installing a new build.

## First launch

1. Open LOCKBOX.
2. Create a PIN/passphrase and confirm it.
3. Unlock the vault with your PIN.
4. Add an authenticator account using its setup secret.
5. Open the account to display its current six-digit code.

**Keep your PIN safe.** There is no PIN recovery mechanism. If you forget it, the encrypted TOTP vault cannot be decrypted.

## Password manager

The main menu offers three entry types:

- **Add password** stores a service name, optional username and password without requiring a 2FA secret.
- **Add password + 2FA** stores the password and TOTP secret together.
- **Add 2FA only** keeps the original authenticator-only workflow.

Open any entry to see its details in one place. Passwords are hidden by default and can be revealed with the on-screen control. Entries with a TOTP secret also show the current six-digit code and its refresh timer. Long-press an entry in the main list to delete it.

The on-device entry keyboard includes a dedicated symbols page, including apostrophe (`'`), quotation marks, punctuation and common password symbols. Use `#` to switch between letters/numbers and symbols, `_` to insert a space, `<` to delete, and `>` to save. Hold OK to toggle uppercase/lowercase.

### Type credentials over USB or Bluetooth

On an entry with saved credentials, use **Type user** or **Type pass** to send that field as keyboard input. LOCKBOX does not type automatically when an entry is opened.

**Bluetooth keyboard:**
1. Turn Bluetooth on in Flipper Zero settings.
2. Open LOCKBOX, unlock the vault, and select **Connect Bluetooth keyboard** from the main menu.
3. Open Bluetooth settings on the computer or phone and pair with the LOCKBOX keyboard shown in the device list. Confirm the pairing prompt on the Flipper.
4. Return to the account and press **Type user** or **Type pass**. LOCKBOX sends the text over Bluetooth while the keyboard is connected.
5. Select **Disconnect Bluetooth keyboard** when finished.

**USB fallback:** If the Bluetooth keyboard is not active, the existing USB typing behaviour remains available. Disconnect the Bluetooth keyboard from the LOCKBOX menu to switch back to USB.

- Before pressing a typing button, focus the correct username or password field on the receiving device.
- Only type credentials into a device and website you trust.
- The keyboard uses HID keycodes. The receiving device's keyboard layout affects how punctuation appears.
- LOCKBOX only sends credentials after you deliberately press a typing button. It does not copy credentials to the clipboard.

## Adding accounts with a QR code

Most authenticator services provide a QR code during two-factor authentication setup. Because the Flipper has no camera, LOCKBOX includes a PC helper that reads the QR code locally.

### Install the helper dependency

Install Python 3.8 or newer, then run:

```powershell
py -m pip install opencv-python
```

### Decode an image

Save the QR code as an image, then run:

```powershell
py tools/qr_reader.py --image .\authenticator-qr.png
```

### Or use a computer webcam

```powershell
py tools/qr_reader.py --camera 0
```

The helper prints the account details and Base32 secret in your terminal. Enter the secret into LOCKBOX manually.

- The helper runs locally and does not need to send the QR code to a website.
- It does not transfer the secret directly to the Flipper.
- The current helper accepts standard TOTP QR codes configured for SHA-1, six digits and a 30-second period.
- Treat the displayed secret like a password. Do not share it, stream it, or commit it to Git. Clear the terminal when finished.

## Using the USB security-key mode

1. Open LOCKBOX and unlock the TOTP vault.
2. Select **U2F Security Key**.
3. Connect the Flipper to the computer or device requesting authentication.
4. Follow the prompts shown by the FIDO module.
5. When you exit the FIDO module, LOCKBOX returns to its locked screen. Enter your PIN to unlock the TOTP vault again.

The integrated ZeroFIDO implementation provides USB HID FIDO functionality, including legacy U2F support. FIDO credentials and their PIN are managed separately from TOTP accounts.

**Compatibility depends on the website, browser, operating system and authentication flow.** Not every service supports legacy U2F, and this project should not be assumed to support every passkey or FIDO2 feature.

Automatic request approval is disabled. Review prompts on the device before approving authentication requests.

## Building from source

### Requirements

- Python 3.8+
- uFBT (Flipper Build Tool)
- Git, including submodule support

### Clone the repository

Use `--recurse-submodules` so the pinned ZeroFIDO source is downloaded too:

```bash
git clone --recurse-submodules https://github.com/LazyCodez/LOCKBOX.git
cd LOCKBOX
```

If you already cloned the repository without submodules:

```bash
git submodule update --init --recursive
```

### Install uFBT and build

```bash
python -m pip install --upgrade ufbt
ufbt update --index-url=https://up.unleashedflip.com/directory.json --channel=dev
ufbt
```

The generated application package is placed in the build output directory configured by uFBT (the repository's CI workflow uploads the built FAP as an Actions artifact).

For a reproducible build, use the same Unleashed SDK channel and pinned submodule revision as the project workflow.

## Security and privacy notes

- The vault database, including saved usernames and passwords, is encrypted using AES-256-GCM.
- The encryption key is derived from the PIN/passphrase with PBKDF2-HMAC-SHA256 and a per-vault salt.
- There is no PIN reset or recovery process for an existing encrypted vault.
- Encryption at rest does not protect against every form of device compromise, malicious firmware, or memory extraction while the vault is unlocked.
- PIN entry and key derivation may temporarily make the interface unresponsive.
- TOTP secrets, six-digit codes and saved passwords are sensitive. Never post screenshots containing them or commit them to the repository.
- Keep recovery codes and an alternative sign-in method somewhere separate from the Flipper.
- Back up the encrypted vault before updating firmware or the app. Store backups securely.

## Troubleshooting

**LOCKBOX reports an out-of-memory error or crashes**
- Disconnect and reconnect the Flipper, then let it finish restarting.
- Avoid repeatedly launching the app if it continues to fail.
- Check that the device has enough free memory and that you are using a compatible Unleashed firmware build.
- Preserve your vault files. Do not delete the encrypted database as a troubleshooting step.

**The TOTP code is rejected**
- Check that the Flipper's date and time are correct.
- Confirm that the account was added with the complete setup secret.
- Make sure the service is configured for TOTP with SHA-1, six digits and a 30-second period.

**The QR helper cannot read a code**
- Check that OpenCV installed successfully.
- Use a clear, well-lit image with the entire QR code visible.
- Confirm that the QR code is a standard TOTP setup code using the supported parameters.

**USB keyboard typing does not work**
- Use a USB data cable and make sure the host computer is connected.
- Click the intended username or password field before pressing the typing button.
- Check the host keyboard layout if punctuation is entered incorrectly.

**USB security-key authentication does not start**
- Try a known data-capable USB cable.
- Check that the target service supports the authentication method being requested.
- Read the FIDO module's on-device prompts and confirm the request deliberately.

## Project structure

```
LOCKBOX/
├── tools/
│   └── qr_reader.py       # Local PC QR-code helper
├── lib/
│   └── zerofido/          # Pinned ZeroFIDO submodule
├── .github/workflows/     # Automated build workflow
├── lockbox.c              # LOCKBOX application
├── application.fam        # Flipper app/build configuration
├── LICENSE
└── THIRD_PARTY_NOTICES.md
```

## Third-party software and licensing

The combined LOCKBOX application is distributed under **GNU GPL-3.0-or-later**. See [LICENSE](LICENSE).

LOCKBOX includes [ZeroFIDO](https://github.com/MinorGlitch/zerofido), Copyright © 2026 Alex Stoyanov, licensed under GPL-3.0-or-later. ZeroFIDO is included as a pinned Git submodule at `lib/zerofido`.

ZeroFIDO also vendors micro-ecc, which retains its BSD-2-Clause licence. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and the licence files in the vendored source.

## Contributing

Issues and pull requests are welcome. Please do not include real TOTP secrets, recovery codes, private keys, device dumps containing credentials, or other sensitive authentication data in bug reports.

When reporting a bug, include:
- Flipper model and firmware version
- LOCKBOX build or commit
- Steps to reproduce the issue
- The exact error message, if one appears

## Disclaimer

LOCKBOX is provided **as is**, without warranty. Use it at your own risk. Always keep independent recovery methods for accounts protected by LOCKBOX.

---

Made by [LazyCodez](https://github.com/LazyCodez).
