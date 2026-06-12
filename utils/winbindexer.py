#!/usr/bin/env python3
"""
Winbindex Client - Downloads Winbindex databases and finds version pairs.

Downloads compressed JSON databases from winbindex.m417z.com and identifies
the vulnerable and patched binary versions based on patch month timing.

Adapted from diffrays (https://github.com/pwnfuzz/diffrays) file_downloader.py
"""

import gzip
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests

WINBINDEX_DB_URL = "https://winbindex.m417z.com/data/by_filename_compressed"
DEFAULT_WINDOWS_VERSION = "11-24H2"


def download_winbindex_db(filename: str, output_path: Path) -> Path:
    url = f"{WINBINDEX_DB_URL}/{filename}.json.gz"
    print(f"[*] Downloading winbindex database: {url}")
    try:
        response = requests.get(url, stream=True, timeout=60)
        response.raise_for_status()
        with open(output_path, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
        size = output_path.stat().st_size
        print(f"[+] Database saved: {output_path} ({size:,} bytes)")
        return output_path
    except requests.RequestException as e:
        if hasattr(e, 'response') and e.response is not None and e.response.status_code == 404:
            raise Exception(
                f"Database not found for {filename}. "
                f"Check https://winbindex.m417z.com/data/by_filename_compressed "
                f"for available databases."
            )
        raise Exception(f"Failed to download database: {e}")


def get_patch_tuesday_date(year: int, month: int) -> datetime:
    first_day = datetime(year, month, 1)
    first_weekday = first_day.weekday()
    days_until_first_tuesday = (1 - first_weekday) % 7
    if days_until_first_tuesday == 0 and first_weekday != 1:
        days_until_first_tuesday = 7
    first_tuesday_day = 1 + days_until_first_tuesday
    patch_tuesday_day = first_tuesday_day + 7
    return datetime(year, month, patch_tuesday_day)


def is_near_patch_tuesday(date_str: str, target_month: str, tolerance_days: int = 2) -> bool:
    try:
        date = datetime.strptime(date_str, "%Y-%m-%d")
        target_year, target_month_num = map(int, target_month.split('-'))
        if date.year != target_year or date.month != target_month_num:
            return False
        patch_tuesday = get_patch_tuesday_date(target_year, target_month_num)
        diff = abs((date - patch_tuesday).days)
        return diff <= tolerance_days
    except (ValueError, TypeError):
        return False


def is_version_applicable(kb_data: Dict, target_version: str, current_version: str) -> bool:
    if current_version == target_version:
        return True
    update_info = kb_data.get("updateInfo", {})
    other_versions = update_info.get("otherWindowsVersions", [])
    return target_version in other_versions


def _select_best_version(versions_dict: Dict) -> Optional[Dict]:
    if not versions_dict:
        return None
    sorted_versions = sorted(versions_dict.values(), key=lambda v: v["release_date"], reverse=True)
    direct_matches = [v for v in sorted_versions if v["source"].startswith("direct")]
    fallback_matches = [v for v in sorted_versions if v["source"].startswith("fallback")]
    if direct_matches:
        return direct_matches[0]
    elif fallback_matches:
        return fallback_matches[0]
    return None


def _extract_release_version(kb_data: Dict) -> str:
    assemblies = kb_data.get("assemblies", {})
    if assemblies:
        first_assembly = next(iter(assemblies.values()))
        return first_assembly.get("assemblyIdentity", {}).get("version", "")
    update_info = kb_data.get("updateInfo", {})
    return update_info.get("releaseVersion", "")


def find_version_pair(
    db_path: Path,
    filename: str,
    patch_month: str,
    windows_version: str = DEFAULT_WINDOWS_VERSION,
) -> Tuple[Optional[Dict], Optional[Dict]]:
    with gzip.open(db_path, "rt", encoding="utf-8") as f:
        data = json.load(f)

    target_year, target_month = map(int, patch_month.split('-'))
    if target_month == 1:
        prev_year, prev_month = target_year - 1, 12
    else:
        prev_year, prev_month = target_year, target_month - 1
    prev_month_str = f"{prev_year:04d}-{prev_month:02d}"

    prev_patch_tuesday = get_patch_tuesday_date(prev_year, prev_month)
    current_patch_tuesday = get_patch_tuesday_date(target_year, target_month)

    print(f"[+] Searching for patched version in: {patch_month}")
    print(f"    Patch Tuesday: {current_patch_tuesday.strftime('%Y-%m-%d')}")
    print(f"[+] Searching for vulnerable version in: {prev_month_str}")
    print(f"    Patch Tuesday: {prev_patch_tuesday.strftime('%Y-%m-%d')}")

    patch_versions = {}
    vulnerable_patch_tuesday = {}
    vulnerable_after_patch_tuesday = {}
    vulnerable_all = {}

    for sha256, entry in data.items():
        file_info = entry.get("fileInfo", {})
        timestamp = file_info.get("timestamp")
        virtual_size = file_info.get("virtualSize")
        win_versions = entry.get("windowsVersions", {})

        if not timestamp or not virtual_size:
            continue

        for current_version, version_data in win_versions.items():
            is_direct = (current_version == windows_version)
            is_fallback = False

            if not is_direct:
                for kb_id_check, kb_check in version_data.items():
                    if is_version_applicable(kb_check, windows_version, current_version):
                        is_fallback = True
                        break

            if not is_direct and not is_fallback:
                continue

            source_label = f"direct ({windows_version})" if is_direct else f"fallback ({current_version} -> {windows_version})"

            for kb_id, kb_data in version_data.items():
                if not is_direct and not is_version_applicable(kb_data, windows_version, current_version):
                    continue

                update_info = kb_data.get("updateInfo", {})
                release_date = update_info.get("releaseDate")
                release_version = _extract_release_version(kb_data)

                if not release_date or not release_version:
                    continue

                version_entry = {
                    "timestamp": timestamp,
                    "virtual_size": virtual_size,
                    "sha256": sha256,
                    "release_date": release_date,
                    "kb_id": kb_id,
                    "release_version": release_version,
                    "update_url": update_info.get("updateUrl", ""),
                    "source": source_label,
                }

                if is_near_patch_tuesday(release_date, patch_month):
                    if release_version not in patch_versions or release_date > patch_versions[release_version]["release_date"]:
                        patch_versions[release_version] = version_entry

                elif release_date.startswith(prev_month_str):
                    if release_version not in vulnerable_all or release_date > vulnerable_all[release_version]["release_date"]:
                        vulnerable_all[release_version] = version_entry

                    try:
                        release_dt = datetime.strptime(release_date, "%Y-%m-%d")
                        if is_near_patch_tuesday(release_date, prev_month_str):
                            if release_version not in vulnerable_patch_tuesday or release_date > vulnerable_patch_tuesday[release_version]["release_date"]:
                                vulnerable_patch_tuesday[release_version] = version_entry
                        elif release_dt >= prev_patch_tuesday:
                            if release_version not in vulnerable_after_patch_tuesday or release_date > vulnerable_after_patch_tuesday[release_version]["release_date"]:
                                vulnerable_after_patch_tuesday[release_version] = version_entry
                    except ValueError:
                        continue

    patch_version = _select_best_version(patch_versions)
    if patch_version:
        print(f"[+] Patched version: {patch_version['release_version']} ({patch_version['release_date']})")
    else:
        print(f"[-] No patched version found for {patch_month}")

    vulnerable_version = None
    vulnerable_pt = _select_best_version(vulnerable_patch_tuesday)
    if vulnerable_pt:
        vulnerable_version = vulnerable_pt
        print(f"[+] Vulnerable version: {vulnerable_version['release_version']} ({vulnerable_version['release_date']}) [Patch Tuesday]")
    else:
        vulnerable_apt = _select_best_version(vulnerable_after_patch_tuesday)
        if vulnerable_apt:
            vulnerable_version = vulnerable_apt
            print(f"[+] Vulnerable version: {vulnerable_version['release_version']} ({vulnerable_version['release_date']}) [After Patch Tuesday]")
        else:
            vulnerable_gen = _select_best_version(vulnerable_all)
            if vulnerable_gen:
                vulnerable_version = vulnerable_gen
                print(f"[+] Vulnerable version: {vulnerable_version['release_version']} ({vulnerable_version['release_date']}) [General]")
            else:
                print(f"[-] No vulnerable version found for {prev_month_str}")

    return patch_version, vulnerable_version
