#!/usr/bin/env python3
"""Read an otpauth://totp QR code locally and display its setup fields.

No network requests are made and the decoded secret is never written to disk.
The secret is displayed in the terminal so it can be entered into LOCKBOX.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import sys
from urllib.parse import parse_qs, unquote, urlparse

try:
    import cv2
except ImportError:
    print("Missing dependency. Install it with: py -m pip install opencv-python", file=sys.stderr)
    raise SystemExit(2)


def parse_totp_uri(value: str) -> tuple[str, str, str]:
    parsed = urlparse(value.strip())
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("This QR code is not an otpauth://totp setup code.")

    params = parse_qs(parsed.query, strict_parsing=False)
    secret_values = params.get("secret", [])
    if not secret_values:
        raise ValueError("The QR code does not contain a TOTP secret.")

    secret = "".join(secret_values[0].split()).upper()
    try:
        base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    except (binascii.Error, ValueError):
        raise ValueError("The QR code contains an invalid Base32 secret.") from None

    algorithm = params.get("algorithm", ["SHA1"])[0].upper()
    digits = params.get("digits", ["6"])[0]
    period = params.get("period", ["30"])[0]
    if algorithm != "SHA1" or digits != "6" or period != "30":
        raise ValueError(
            f"Unsupported TOTP settings: algorithm={algorithm}, digits={digits}, "
            f"period={period}. LOCKBOX currently expects SHA1 / 6 digits / 30 seconds."
        )

    label = unquote(parsed.path.lstrip("/"))
    issuer = params.get("issuer", [""])[0]
    if ":" in label:
        path_issuer, account = label.split(":", 1)
        account = account.strip()
        issuer = issuer or path_issuer.strip()
    else:
        account = label.strip()

    display_name = f"{issuer}: {account}" if issuer and account else account or issuer or "Imported account"
    return display_name, secret, issuer


def decode_image(path: str) -> str:
    image = cv2.imread(path)
    if image is None:
        raise ValueError(f"Could not open image: {path}")
    value, points, _ = cv2.QRCodeDetector().detectAndDecode(image)
    if not value:
        raise ValueError("No readable QR code was found in that image.")
    return value


def decode_camera(camera_index: int) -> str:
    camera = cv2.VideoCapture(camera_index)
    if not camera.isOpened():
        raise ValueError(f"Could not open camera {camera_index}.")
    detector = cv2.QRCodeDetector()
    print("Show the authenticator QR code to the camera. Press Q to cancel.")
    try:
        while True:
            ok, frame = camera.read()
            if not ok:
                raise ValueError("The camera stopped providing frames.")
            value, points, _ = detector.detectAndDecode(frame)
            if value:
                return value
            cv2.imshow("LOCKBOX QR setup (Q to cancel)", frame)
            if cv2.waitKey(1) & 0xFF in (ord("q"), ord("Q")):
                raise ValueError("Scan cancelled.")
    finally:
        camera.release()
        cv2.destroyAllWindows()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Decode a TOTP authenticator QR code for manual entry into LOCKBOX."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--image", help="Path to a QR-code image")
    source.add_argument("--camera", type=int, metavar="INDEX", help="Use a webcam (usually index 0)")
    args = parser.parse_args()

    try:
        uri = decode_image(args.image) if args.image else decode_camera(args.camera)
        name, secret, issuer = parse_totp_uri(uri)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print("\nQR code decoded locally.")
    print(f"Account: {name}")
    print(f"Issuer: {issuer or '(not provided)'}")
    print(f"Base32 secret: {secret}")
    print("\nEnter the account name and Base32 secret manually in LOCKBOX.")
    print("Treat the secret like a password. Clear this terminal output afterwards.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
