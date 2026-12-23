# LOCKBOX

A standalone Flipper Zero authenticator app targeting **Unleashed firmware**.

> **Status: early development.** The app now includes manual account entry, six-digit TOTP display, automatic 30-second refresh, and SD-card persistence. Account secrets are currently stored as plaintext on the SD card. Do not use this prototype for important accounts until encrypted storage and device testing are complete.

## Planned features

- TOTP (RFC 6238): six-digit SHA-1 codes with a 30-second period. The calculation core is implemented; UI integration and live countdown remain in progress.
- Multiple authenticator entries.
- Manual secret entry, with QR import considered for a later release.
- Local-only operation: code generation must not require a network connection.
- Protected secret storage; secrets must not be written to logs or exported in plaintext.
- U2F: integration with the Flipper firmware's existing U2F capability where the firmware exposes a supported interface. A normal external FAP cannot independently implement USB HID/U2F host interactions while it is not running as firmware.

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

Once a successful FAP build is available, copy the generated `.fap` file to the Flipper microSD card under:

```
/apps/Tools/
```

Then open **Apps → Tools → Lockbox**.

## Security notes

- Never commit authenticator secrets, recovery codes, vault exports, or device keys.
- A six-digit TOTP code is time-sensitive and should be treated as a password.
- Do not rely on this project for important accounts until secret storage, clock handling, test vectors, and recovery behavior have been independently tested.
- U2F is not the same thing as TOTP. U2F requires a supported USB HID/security-key implementation and compatible firmware integration.

## License

MIT. See [LICENSE](LICENSE).
