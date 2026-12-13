#!/usr/bin/env python3
"""Fetch the pinned upstream Android AAR; verify the release archive before extracting.

The binary is a build dependency, not a checked-in artifact. Never download a
moving "latest" release, and fail closed on any checksum or archive mismatch.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import urllib.request
import zipfile

VERSION = "v26.11.9"
URL = f"https://github.com/XTLS/libXray/releases/download/{VERSION}/libxray-android.zip"
SHA256 = "1b1aa12124a7112af983a6cea74c77f27aadc6b650acf3c5a57019619ba9fa48"
MEMBER = "libxray-android/libXray.aar"
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "app" / "build" / "external" / "libXray.aar"
ARCHIVE = OUT.parent / "libxray-android.zip"


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT.parent) as tmp:
        archive = ARCHIVE
        cached = archive.is_file() and hashlib.sha256(archive.read_bytes()).hexdigest() == SHA256
        if not cached:
            downloaded = Path(tmp) / "libxray.zip"
            request = urllib.request.Request(URL, headers={"User-Agent": "WilyScout-build"})
            with urllib.request.urlopen(request, timeout=180) as response, downloaded.open("wb") as dest:
                shutil.copyfileobj(response, dest)
            digest = hashlib.sha256(downloaded.read_bytes()).hexdigest()
            if digest != SHA256:
                raise RuntimeError(f"libXray archive SHA-256 mismatch: {digest}")
            os.replace(downloaded, archive)
        with zipfile.ZipFile(archive) as source:
            info = source.getinfo(MEMBER)
            if info.file_size > 200 * 1024 * 1024:
                raise RuntimeError("libXray AAR is unexpectedly large")
            extracted = Path(tmp) / "libXray.aar"
            with source.open(info) as src, extracted.open("wb") as dst:
                shutil.copyfileobj(src, dst)
        os.replace(extracted, OUT)
        print(f"libXray {VERSION}: verified upstream archive and extracted AAR")


if __name__ == "__main__":
    main()
