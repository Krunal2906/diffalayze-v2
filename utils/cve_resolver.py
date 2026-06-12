#!/usr/bin/env python3
"""
CVE Resolver - Maps CVE IDs to affected Windows components and patch months.

Uses the Microsoft Security Response Center (MSRC) API to resolve a CVE ID
into the affected component filename and the patch month when it was fixed.

Adapted from diffrays (https://github.com/pwnfuzz/diffrays) file_downloader.py
"""

import json
import re
from typing import Dict, List, Optional

import requests

MSRC_API_BASE = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"


def get_component_mapping() -> List[Dict[str, str]]:
    return [
        {"name": "Windows Common Log File System Driver", "file": "clfs.sys"},
        {"name": "Windows Composite Image File System", "file": "cimfs.sys"},
        {"name": "Windows DWM Core Library", "file": "dwmcore.dll"},
        {"name": "Windows Telephony Service", "file": "tapisrv.dll"},
        {"name": "Windows Kernel", "file": "ntoskrnl.exe"},
        {"name": "Windows USB Print Driver", "file": "usbprint.sys"},
        {"name": "Windows upnphost.dll", "file": "upnphost.dll"},
        {"name": "Windows Internet Information Services", "file": "http.sys"},
        {"name": "Microsoft Streaming Service", "file": "mskssrv.sys"},
        {"name": "Windows Resilient File System (ReFS)", "file": "refs.sys"},
        {"name": "Windows Win32 Kernel Subsystem", "file": "win32kfull.sys"},
        {"name": "Windows TCP/IP", "file": "tcpip.sys"},
        {"name": "Kernel Streaming WOW Thunk Service Driver", "file": "ksthunk.sys"},
        {"name": "Windows exFAT File System", "file": "exfat.sys"},
        {"name": "Windows Fast FAT Driver", "file": "fastfat.sys"},
        {"name": "Windows USB Video Driver", "file": "usbvideo.sys"},
        {"name": "Microsoft Management Console", "file": "mmc.exe"},
        {"name": "Microsoft Local Security Authority Server (lsasrv)", "file": "lsasrv.dll"},
        {"name": "Windows Message Queuing", "file": "mqsvc.exe"},
        {"name": "Windows Kerberos", "file": "kerberos.dll"},
        {"name": "Windows Ancillary Function Driver for WinSock", "file": "afd.sys"},
        {"name": "Winlogon", "file": "winlogon.exe"},
        {"name": "Windows Hyper-V NT Kernel Integration VSP", "file": "vkrnlintvsp.sys"},
        {"name": "Windows Hyper-V", "file": "hvix64.exe"},
        {"name": "Windows Hyper-V", "file": "hvax64.exe"},
        {"name": "Windows Hyper-V", "file": "hvloader.dll"},
        {"name": "Windows Hyper-V", "file": "kdhvcom.dll"},
        {"name": "Windows Power Dependency Coordinator", "file": "pdc.sys"},
        {"name": "Windows Cryptographic Services", "file": "cryptsvc.dll"},
        {"name": "Windows Remote Desktop Services", "file": "termsrv.dll"},
        {"name": "Windows BitLocker", "file": "fvevol.sys"},
        {"name": "Windows Core Messaging", "file": "CoreMessaging.dll"},
        {"name": "Windows Boot Manager", "file": "bootmgfw.efi"},
        {"name": "Windows Boot Loader", "file": "winload.exe"},
        {"name": "Windows Task Scheduler", "file": "WPTaskScheduler.dll"},
        {"name": "Windows Secure Channel", "file": "schannel.dll"},
        {"name": "Windows Local Session Manager (LSM)", "file": "lsm.dll"},
        {"name": "Windows LDAP - Lightweight Directory Access Protocol", "file": "Wldap32.dll"},
        {"name": "Web Threat Defense (WTD.sys)", "file": "wtd.sys"},
        {"name": "Windows Storage Port Driver", "file": "storport.sys"},
        {"name": "Windows NTFS", "file": "ntfs.sys"},
        {"name": "Windows Netlogon", "file": "netlogon.dll"},
        {"name": "Windows Remote Access Connection Manager", "file": "rasman.dll"},
        {"name": "Windows Local Security Authority Subsystem Service (LSASS)", "file": "lsass.exe"},
        {"name": "Windows DHCP Server", "file": "dhcpssvc.dll"},
    ]


def validate_cve_format(cve_id: str) -> bool:
    return bool(re.match(r'^CVE-\d{4}-\d{4,}$', cve_id.upper()))


def fetch_cve_data(cve_id: str) -> Optional[Dict]:
    url = f"{MSRC_API_BASE}/{cve_id}"
    headers = {
        'User-Agent': 'diffalayze/2.0',
        'Accept': 'application/json',
    }
    try:
        response = requests.get(url, headers=headers, timeout=30)
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            print(f"[-] CVE {cve_id} not found in Microsoft database")
            return None
        else:
            print(f"[-] MSRC API error: HTTP {response.status_code}")
            return None
    except requests.exceptions.RequestException as e:
        print(f"[-] MSRC API request failed: {e}")
        return None
    except json.JSONDecodeError as e:
        print(f"[-] Failed to parse MSRC JSON: {e}")
        return None


def extract_cve_info(data: Dict) -> Dict:
    """Extract CVE metadata including FAQ, CWE, description, and CVSS."""
    # Base fields
    result = {
        'cve_title': data.get('cveTitle', ''),
        'description': data.get('description', ''),
        'tag': data.get('tag', ''),
        'release_number': data.get('releaseNumber', ''),
    }

    # Extract FAQ entries from the MSRC API response
    faq_list = data.get('faqItems', [])
    faq_text = ""
    if faq_list:
        faq_parts = []
        for faq in faq_list:
            q = faq.get('question', '').strip()
            a = faq.get('answer', '').strip()
            if q and a:
                faq_parts.append(f"Q: {q}\nA: {a}")
        faq_text = "\n\n".join(faq_parts)
    result['faq'] = faq_text

    # Extract CWE from impact data
    cwe = ""
    impact = data.get('impact', [])
    if isinstance(impact, list):
        for imp in impact:
            if isinstance(imp, dict):
                cwe_val = imp.get('cwe', '')
                if cwe_val:
                    cwe = cwe_val
                    break
    result['cwe'] = cwe

    # Extract CVSS base score
    cvss_score = 0.0
    severity = data.get('severity', '')
    if isinstance(severity, str):
        severity = severity.strip()
    cvss_data = data.get('cvss', {})
    if isinstance(cvss_data, dict):
        cvss_score = cvss_data.get('baseScore', 0.0)
    result['cvss_score'] = float(cvss_score) if cvss_score else 0.0
    result['severity'] = severity

    return result


def find_matching_components(cve_info: Dict, component_mapping: List[Dict]) -> List[Dict]:
    matches = []
    tag = cve_info.get('tag', '')
    if not tag:
        return matches
    if tag.startswith("Role: "):
        tag = tag[6:]
    for component in component_mapping:
        if tag == component["name"]:
            matches.append({
                'name': component["name"],
                'file': component["file"],
            })
    return matches


def release_number_to_patch_month(release_number: str) -> Optional[str]:
    if not release_number:
        return None
    month_map = {
        'Jan': '01', 'Feb': '02', 'Mar': '03', 'Apr': '04',
        'May': '05', 'Jun': '06', 'Jul': '07', 'Aug': '08',
        'Sep': '09', 'Oct': '10', 'Nov': '11', 'Dec': '12',
    }
    try:
        year, month_name = release_number.split('-')
        month_num = month_map.get(month_name)
        if month_num:
            return f"{year}-{month_num}"
    except ValueError:
        pass
    return None


def resolve_cve(cve_id: str) -> Optional[Dict]:
    cve_id = cve_id.strip().upper()
    if not validate_cve_format(cve_id):
        print(f"[-] Invalid CVE format: {cve_id}. Use format: CVE-YYYY-NNNNN")
        return None

    print(f"[*] Resolving {cve_id} via Microsoft Security Response Center API...")
    cve_data = fetch_cve_data(cve_id)
    if not cve_data:
        print(f"[-] Could not retrieve CVE data. Use --filename and --patch-month for manual mode.")
        return None

    cve_info = extract_cve_info(cve_data)
    title = cve_info.get('cve_title', '')
    print(f"[+] CVE Title: {title}")

    component_mapping = get_component_mapping()
    matches = find_matching_components(cve_info, component_mapping)
    if not matches:
        tag = cve_info.get('tag', '')
        print(f"[-] No matching component found (tag: '{tag}')")
        print(f"    Use --filename and --patch-month for manual mode.")
        return None

    filename = matches[0]["file"]
    component_name = matches[0]["name"]
    patch_month = release_number_to_patch_month(cve_info.get('release_number', ''))

    if not patch_month:
        print(f"[-] Could not parse patch month from release number: {cve_info.get('release_number', '')}")
        print(f"    Use --filename and --patch-month for manual mode.")
        return None

    result = {
        'cve_id': cve_id,
        'filename': filename,
        'patch_month': patch_month,
        'title': title,
        'component_name': component_name,
        'tag': cve_info.get('tag', ''),
        'description': cve_info.get('description', ''),
        'faq': cve_info.get('faq', ''),
        'cwe': cve_info.get('cwe', ''),
        'cvss_score': cve_info.get('cvss_score', 0.0),
        'severity': cve_info.get('severity', ''),
    }

    print(f"[+] Affected component: {component_name} ({filename})")
    print(f"[+] Patch month: {patch_month}")
    if cve_info.get('cwe'):
        print(f"[+] CWE: {cve_info['cwe']}")
    if cve_info.get('cvss_score'):
        print(f"[+] CVSS: {cve_info['cvss_score']}")
    return result
