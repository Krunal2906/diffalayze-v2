#!/usr/bin/env python3
"""
Binary Downloader - Downloads binaries from Microsoft Symbol Server.

Takes version info dicts from winbindexer and downloads the actual binary
files using the Microsoft Symbol Server URL format.

Adapted from diffrays (https://github.com/pwnfuzz/diffrays) file_downloader.py
"""

import os
from pathlib import Path
from typing import Dict

import requests

MSDL_BASE_URL = "https://msdl.microsoft.com/download/symbols"


def download_binary(
    version_info: Dict,
    filename: str,
    output_dir: Path,
    version_type: str,
) -> Path:
    timestamp = version_info["timestamp"]
    virtual_size = version_info["virtual_size"]
    release_version = version_info["release_version"]

    timestamp_hex = f"{timestamp:08X}"
    size_hex = f"{virtual_size:X}"

    url = f"{MSDL_BASE_URL}/{filename}/{timestamp_hex}{size_hex}/{filename}"

    file_ext = Path(filename).suffix
    file_stem = Path(filename).stem
    local_filename = f"{file_stem}_{release_version}{file_ext}"
    local_path = output_dir / local_filename

    if local_path.exists():
        existing_size = local_path.stat().st_size
        print(f"[+] {version_type.capitalize()} version already exists: {local_path} ({existing_size:,} bytes)")
        return local_path

    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"[*] Downloading {version_type} version...")
    print(f"    URL: {url}")
    print(f"    Save: {local_path}")

    try:
        response = requests.get(url, stream=True, timeout=120)
        response.raise_for_status()

        total_size = int(response.headers.get('content-length', 0))
        downloaded = 0

        with open(local_path, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
                downloaded += len(chunk)
                if total_size > 0:
                    pct = (downloaded / total_size) * 100
                    print(f"\r    Progress: {downloaded:,}/{total_size:,} bytes ({pct:.1f}%)", end="", flush=True)

        print()
        file_size = os.path.getsize(local_path)
        print(f"[+] Downloaded: {local_filename} ({file_size:,} bytes)")
        return local_path

    except requests.RequestException as e:
        if local_path.exists():
            local_path.unlink()
        raise Exception(f"Failed to download {version_type} version: {e}")
