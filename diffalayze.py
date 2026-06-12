#!/usr/bin/env python3
"""
  diffalayze v2 - Automated binary patch diffing & LLM-assisted security analysis

  Usage:
    python diffalayze.py --cve CVE-2025-32706 -a -lb auto
    python diffalayze.py --filename clfs.sys --patch-month 2025-03 -a -lb auto
    python diffalayze.py --input-dir targets/cve-2025-32706/llm_input -lb auto

  MIT License - Copyright (c) 2025 SySS GmbH
"""

__version__ = '2.0.2'

import argparse
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional


def load_dotenv(env_path: Path):
    """Load KEY=VALUE pairs from a .env file into os.environ (if not already set)."""
    if not env_path.exists():
        return
    loaded = 0
    with open(env_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if key and key not in os.environ:
                os.environ[key] = value
                loaded += 1
    if loaded:
        print(f"[+] Loaded {loaded} env vars from {env_path.name}")


APP_ROOT = Path(__file__).resolve().parent
load_dotenv(APP_ROOT / ".env")
TARGETS_DIR = (APP_ROOT / "targets").resolve()
UTILS_DIR = (APP_ROOT / "utils").resolve()

sys.path.insert(0, str(UTILS_DIR))

from cve_resolver import resolve_cve
from winbindexer import download_winbindex_db, find_version_pair, DEFAULT_WINDOWS_VERSION
from binary_downloader import download_binary
from ghidriff_runner import check_ghidriff_installed, run_ghidriff


def banner():
    print(f"diffalayze v{__version__} - Automated Binary Patch Diffing & LLM Analysis\n")


def setup_target_dir(cve_id: str) -> Path:
    safe_name = cve_id.lower().replace(":", "-")
    target_dir = TARGETS_DIR / safe_name
    for sub in ("old", "new", "llm_input", "archive"):
        (target_dir / sub).mkdir(parents=True, exist_ok=True)
    print(f"[+] Target directory: {target_dir}")
    return target_dir


def has_ghidriff_output(ghidriff_dir: Path) -> bool:
    if not ghidriff_dir.exists():
        return False
    md_files = list(ghidriff_dir.glob("*.md"))
    html_files = list(ghidriff_dir.rglob("*.html"))
    return bool(md_files or html_files)


def _extract_ghidriff_json_context(ghidriff_dir: Path) -> tuple[str, str]:
    """Parse Ghidriff JSON for added/deleted functions. Returns (added_text, deleted_text)."""
    json_dir = ghidriff_dir / "json"
    if not json_dir.exists():
        return "", ""

    json_files = list(json_dir.glob("*.ghidriff.json"))
    if not json_files:
        return "", ""

    try:
        import json
        with open(json_files[0], encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return "", ""

    funcs = data.get("functions", {})
    added = funcs.get("added", [])
    deleted = funcs.get("deleted", [])

    added_lines = []
    if added:
        added_lines.append(f"### ADDED FUNCTIONS ({len(added)}):")
        for f in added:
            name = f.get("fullname", f.get("name", "unknown"))
            sig = f.get("sig", "")
            code = f.get("code", "")
            calling = f.get("calling", [])
            called = f.get("called", [])
            added_lines.append(f"\n**{name}**")
            if sig:
                added_lines.append(f"  Signature: `{sig}`")
            if calling:
                added_lines.append(f"  Called by: {', '.join(calling[:10])}")
            if called:
                added_lines.append(f"  Calls: {', '.join(called)}")
            if code and code.strip():
                added_lines.append(f"  Decompiled code:")
                for code_line in code.strip().split("\n"):
                    added_lines.append(f"    {code_line}")

    deleted_lines = []
    if deleted:
        deleted_lines.append(f"### DELETED FUNCTIONS ({len(deleted)}):")
        for f in deleted:
            name = f.get("fullname", f.get("name", "unknown"))
            deleted_lines.append(f"  - {name}")

    return "\n".join(added_lines), "\n".join(deleted_lines)


def convert_ghidriff_output(ghidriff_dir: Path, llm_input_dir: Path) -> tuple[str, str]:
    """Convert Ghidriff output to MD files and extract added/deleted function context.
    Returns (added_functions_text, deleted_functions_text)."""
    llm_input_dir.mkdir(parents=True, exist_ok=True)

    existing_md = list(llm_input_dir.glob("*.md"))
    if existing_md:
        print(f"[+] Already have {len(existing_md)} MD files in llm_input/")
        # Still extract JSON context even if MD files exist
        return _extract_ghidriff_json_context(ghidriff_dir)

    html_files = list(ghidriff_dir.rglob("*.html"))
    md_files = list(ghidriff_dir.rglob("*.md"))

    # Filter: skip combined/summary files (redundant with per-function files)
    def _is_per_function(md_path: Path) -> bool:
        name = md_path.stem
        # Keep only files with a function name after ".ghidriff."
        if ".ghidriff." in name:
            parts = name.split(".ghidriff.")
            if len(parts) >= 2 and parts[-1] and parts[-1] != "combined":
                return True
        return False

    per_func_files = [md for md in md_files if _is_per_function(md)]
    skipped = len(md_files) - len(per_func_files)
    if skipped:
        print(f"[+] Skipping {skipped} summary/combined files (per-function files used instead)")

    for md in per_func_files:
        dest = llm_input_dir / md.name
        if not dest.exists():
            shutil.copy2(md, dest)
    print(f"[+] Copied {len(per_func_files)} per-function MD files to llm_input/")

    if html_files:
        sys.path.insert(0, str(UTILS_DIR))
        from html2md import convert_file

        converted = 0
        for html in html_files:
            if html.stem.endswith(".combined") or html.stem.endswith(".ghidriff"):
                continue
            md_name = html.stem + ".md"
            md_path = llm_input_dir / md_name
            if not md_path.exists():
                try:
                    content = convert_file(str(html))
                    md_path.write_text(content, encoding="utf-8")
                    converted += 1
                except Exception as e:
                    print(f"[!] Failed to convert {html.name}: {e}")

        if converted:
            print(f"[+] Converted {converted} HTML files to MD in llm_input/")

    final_count = len(list(llm_input_dir.glob("*.md")))
    if final_count == 0:
        print(f"[!] No MD files produced. Check Ghidriff output in {ghidriff_dir}")
    else:
        print(f"[+] {final_count} MD files ready for LLM analysis")

    return _extract_ghidriff_json_context(ghidriff_dir)


def run_llm_analysis(
    target_dir: Path,
    cve_id: str,
    component_name: str,
    component_file: str,
    vuln_build: str,
    patched_build: str,
    llm_backend: str,
    llm_model: Optional[str],
    llm_verbose: bool,
    trigger_cmd: Optional[str],
    level_threshold: str,
    # New features
    cve_title: str = "",
    cve_description: str = "",
    cve_faq: str = "",
    cve_cwe: str = "",
    cve_cvss: float = 0.0,
    cve_severity: str = "",
    eval_mode: bool = False,
    score_threshold: float = 0.5,
    max_iterations: int = 3,
    added_functions: str = "",
    deleted_functions: str = "",
):
    llm_input_dir = target_dir / "llm_input"
    output_file = target_dir / "analysis.md"
    cache_path = target_dir / "analysis_cache.json"

    md_files = list(llm_input_dir.glob("*.md"))
    if not md_files:
        print(f"[-] No MD files in {llm_input_dir} - skipping LLM analysis")
        return

    cmd = [
        sys.executable,
        str(UTILS_DIR / "llmanalyze.py"),
        "-i", str(llm_input_dir),
        "-o", str(output_file),
        "--cache", str(cache_path),
        "--cve-id", cve_id,
        "--component-name", component_name,
        "--component-file", component_file,
        "--vuln-build", vuln_build,
        "--patched-build", patched_build,
        "--llm-backend", llm_backend,
        "--level-threshold", level_threshold,
        "--score-threshold", str(score_threshold),
        "--max-iterations", str(max_iterations),
    ]

    if cve_title:
        cmd += ["--cve-title", cve_title]
    if cve_description:
        cmd += ["--cve-description", cve_description]
    if cve_faq:
        cmd += ["--cve-faq", cve_faq]
    if cve_cwe:
        cmd += ["--cve-cwe", cve_cwe]
    if cve_severity:
        cmd += ["--cve-severity", cve_severity]
    cmd += ["--cve-cvss", str(cve_cvss)]

    if added_functions:
        cmd += ["--added-functions", added_functions]
    if deleted_functions:
        cmd += ["--deleted-functions", deleted_functions]

    if llm_model:
        cmd += ["--llm-model", llm_model]
    if llm_verbose:
        cmd.append("-v")
    if trigger_cmd:
        cmd += ["--trigger-cmd", trigger_cmd]
    if eval_mode:
        cmd.append("--eval")

    print(f"\n[*] Starting LLM analysis ({llm_backend})...")
    import subprocess
    result = subprocess.run(cmd)
    return result.returncode


def try_copy_existing_diff_files(target_dir: Path, old_dir: Path, new_dir: Path):
    old_binaries = list(old_dir.glob("*.sys")) + list(old_dir.glob("*.exe")) + list(old_dir.glob("*.dll"))
    new_binaries = list(new_dir.glob("*.sys")) + list(new_dir.glob("*.exe")) + list(new_dir.glob("*.dll"))

    old_version = old_dir.name if old_binaries else "unknown"
    new_version = new_dir.name if new_binaries else "unknown"

    old_lookup = TARGETS_DIR.parent / "diffalayze" / "targets"
    if old_lookup.exists():
        for cve_dir in old_lookup.iterdir():
            if cve_dir.is_dir():
                llm_input = cve_dir / "llm_input"
                if llm_input.exists():
                    md_files = list(llm_input.glob("*.md"))
                    if md_files:
                        for md in md_files:
                            dest = target_dir / "llm_input" / md.name
                            if not dest.exists():
                                shutil.copy2(md, dest)
                        print(f"[+] Copied {len(md_files)} existing diff files from {cve_dir.name}")


def run_autodiff_cve(
    cve_id: str,
    windows_version: str,
    analyze: bool,
    llm_backend: str,
    llm_model: Optional[str],
    llm_verbose: bool,
    trigger_cmd: Optional[str],
    level_threshold: str,
    verbose: bool,
    ghidra_path: Optional[str],
    eval_mode: bool = False,
    score_threshold: float = 0.5,
    max_iterations: int = 3,
):
    print("=" * 60)
    print(f"  CVE Mode: {cve_id}")
    print("=" * 60)

    cve_info = resolve_cve(cve_id)
    if not cve_info:
        return 1

    filename = cve_info["filename"]
    patch_month = cve_info["patch_month"]
    component_name = cve_info["component_name"]
    cve_id = cve_info["cve_id"]
    cve_title = cve_info.get("title", "")
    cve_description = cve_info.get("description", "")
    cve_faq = cve_info.get("faq", "")
    cve_cwe = cve_info.get("cwe", "")
    cve_cvss = cve_info.get("cvss_score", 0.0)
    cve_severity = cve_info.get("severity", "")

    target_dir = setup_target_dir(cve_id)
    db_path = target_dir / f"{Path(filename).stem}.json.gz"

    try:
        print(f"\n[*] Step 1: Downloading winbindex database for {filename}...")
        download_winbindex_db(filename, db_path)

        print(f"\n[*] Step 2: Finding vulnerable and patched versions...")
        patch_info, vuln_info = find_version_pair(db_path, filename, patch_month, windows_version)

        if not patch_info:
            print(f"[-] No patched version found")
            return 1
        if not vuln_info:
            print(f"[-] No vulnerable version found")
            return 1

        vuln_build = vuln_info.get("release_version", "unknown")
        patched_build = patch_info.get("release_version", "unknown")

        old_dir = target_dir / "old"
        new_dir = target_dir / "new"

        print(f"\n[*] Step 3: Downloading binaries from Microsoft Symbol Server...")
        old_path = download_binary(vuln_info, filename, old_dir, "vulnerable")
        new_path = download_binary(patch_info, filename, new_dir, "patched")

        llm_input_dir = target_dir / "llm_input"

        ghidriff_ok = False
        print(f"\n[*] Step 4: Running Ghidriff patch diff...")
        ghidriff_output = target_dir / "ghidriff_output"

        if check_ghidriff_installed():
            try:
                result = run_ghidriff(old_path, new_path, ghidriff_output, sxs=True, verbose=verbose, ghidra_path=ghidra_path)
                ghidriff_ok = result is not None and has_ghidriff_output(ghidriff_output)
            except RuntimeError as e:
                print(f"[-] Ghidriff error: {e}")
        else:
            from ghidriff_runner import print_ghidra_setup_guide
            print_ghidra_setup_guide(old_path, new_path, target_dir)

        if ghidriff_ok:
            ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
            archive_dir = target_dir / "archive" / f"ghidriff_{ts}"
            archive_dir.mkdir(parents=True, exist_ok=True)
            for item in ghidriff_output.iterdir():
                dest = archive_dir / item.name
                if item.is_dir():
                    shutil.copytree(item, dest, dirs_exist_ok=True)
                else:
                    shutil.copy2(item, dest)
            print(f"[+] Archived Ghidriff output to {archive_dir}")

            print(f"\n[*] Step 5: Converting Ghidriff output for LLM analysis...")
            added_functions, deleted_functions = convert_ghidriff_output(ghidriff_output, llm_input_dir)
        else:
            print(f"\n[*] Step 5: Looking for existing diff files...")
            try_copy_existing_diff_files(target_dir, old_dir, new_dir)
            added_functions = ""
            deleted_functions = ""

            llm_input_files = list(llm_input_dir.glob("*.md"))
            if llm_input_files:
                print(f"[+] Found {len(llm_input_files)} existing MD files in llm_input/")
            else:
                print(f"[!] No diff files available. LLM analysis requires function-level diffs.")
                print(f"    You can place .md files manually in: {llm_input_dir}")
                print(f"    Then run: python diffalayze.py --input-dir \"{llm_input_dir}\" -a")

        if analyze:
            print(f"\n[*] Step 6: Running LLM security analysis...")
            run_llm_analysis(
                target_dir=target_dir,
                cve_id=cve_id,
                component_name=component_name,
                component_file=filename,
                vuln_build=vuln_build,
                patched_build=patched_build,
                llm_backend=llm_backend,
                llm_model=llm_model,
                llm_verbose=llm_verbose,
                trigger_cmd=trigger_cmd,
                level_threshold=level_threshold,
                cve_title=cve_title,
                cve_description=cve_description,
                cve_faq=cve_faq,
                cve_cwe=cve_cwe,
                cve_cvss=cve_cvss,
                cve_severity=cve_severity,
                eval_mode=eval_mode,
                score_threshold=score_threshold,
                max_iterations=max_iterations,
                added_functions=added_functions,
                deleted_functions=deleted_functions,
            )

        print(f"\n[+] Done! Results in: {target_dir}")
        return 0

    finally:
        try:
            if db_path.exists():
                db_path.unlink()
        except Exception:
            pass


def run_autodiff_manual(
    filename: str,
    patch_month: str,
    windows_version: str,
    analyze: bool,
    llm_backend: str,
    llm_model: Optional[str],
    llm_verbose: bool,
    trigger_cmd: Optional[str],
    level_threshold: str,
    verbose: bool,
    ghidra_path: Optional[str],
    eval_mode: bool = False,
    score_threshold: float = 0.5,
    max_iterations: int = 3,
):
    print("=" * 60)
    print(f"  Manual Mode: {filename} / {patch_month}")
    print("=" * 60)

    target_dir = setup_target_dir(f"{Path(filename).stem}_{patch_month}")
    db_path = target_dir / f"{Path(filename).stem}.json.gz"

    try:
        print(f"\n[*] Step 1: Downloading winbindex database for {filename}...")
        download_winbindex_db(filename, db_path)

        print(f"\n[*] Step 2: Finding vulnerable and patched versions...")
        patch_info, vuln_info = find_version_pair(db_path, filename, patch_month, windows_version)

        if not patch_info:
            print(f"[-] No patched version found")
            return 1
        if not vuln_info:
            print(f"[-] No vulnerable version found")
            return 1

        vuln_build = vuln_info.get("release_version", "unknown")
        patched_build = patch_info.get("release_version", "unknown")

        old_dir = target_dir / "old"
        new_dir = target_dir / "new"

        print(f"\n[*] Step 3: Downloading binaries from Microsoft Symbol Server...")
        old_path = download_binary(vuln_info, filename, old_dir, "vulnerable")
        new_path = download_binary(patch_info, filename, new_dir, "patched")

        llm_input_dir = target_dir / "llm_input"

        ghidriff_ok = False
        print(f"\n[*] Step 4: Running Ghidriff patch diff...")
        ghidriff_output = target_dir / "ghidriff_output"

        if check_ghidriff_installed():
            try:
                result = run_ghidriff(old_path, new_path, ghidriff_output, sxs=True, verbose=verbose, ghidra_path=ghidra_path)
                ghidriff_ok = result is not None and has_ghidriff_output(ghidriff_output)
            except RuntimeError as e:
                print(f"[-] Ghidriff error: {e}")
        else:
            from ghidriff_runner import print_ghidra_setup_guide
            print_ghidra_setup_guide(old_path, new_path, target_dir)

        if ghidriff_ok:
            ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
            archive_dir = target_dir / "archive" / f"ghidriff_{ts}"
            archive_dir.mkdir(parents=True, exist_ok=True)
            for item in ghidriff_output.iterdir():
                dest = archive_dir / item.name
                if item.is_dir():
                    shutil.copytree(item, dest, dirs_exist_ok=True)
                else:
                    shutil.copy2(item, dest)

            print(f"\n[*] Step 5: Converting Ghidriff output for LLM analysis...")
            added_functions, deleted_functions = convert_ghidriff_output(ghidriff_output, llm_input_dir)
        else:
            print(f"\n[*] Step 5: Looking for existing diff files...")
            try_copy_existing_diff_files(target_dir, old_dir, new_dir)
            added_functions = ""
            deleted_functions = ""

            llm_input_files = list(llm_input_dir.glob("*.md"))
            if llm_input_files:
                print(f"[+] Found {len(llm_input_files)} existing MD files in llm_input/")
            else:
                print(f"[!] No diff files available. LLM analysis requires function-level diffs.")
                print(f"    You can place .md files manually in: {llm_input_dir}")
                print(f"    Then run: python diffalayze.py --input-dir \"{llm_input_dir}\" -a")

        if analyze:
            print(f"\n[*] Step 6: Running LLM security analysis...")
            run_llm_analysis(
                target_dir=target_dir,
                cve_id=f"{filename}_{patch_month}",
                component_name=filename,
                component_file=filename,
                vuln_build=vuln_build,
                patched_build=patched_build,
                llm_backend=llm_backend,
                llm_model=llm_model,
                llm_verbose=llm_verbose,
                trigger_cmd=trigger_cmd,
                level_threshold=level_threshold,
                eval_mode=eval_mode,
                score_threshold=score_threshold,
                max_iterations=max_iterations,
                added_functions=added_functions,
                deleted_functions=deleted_functions,
            )

        print(f"\n[+] Done! Results in: {target_dir}")
        return 0

    finally:
        try:
            if db_path.exists():
                db_path.unlink()
        except Exception:
            pass


def run_analyze_only(
    input_dir: Path,
    output_file: Optional[Path],
    llm_backend: str,
    llm_model: Optional[str],
    llm_verbose: bool,
    trigger_cmd: Optional[str],
    level_threshold: str,
    cve_id: str,
    component_name: str,
    component_file: str,
    vuln_build: str,
    patched_build: str,
    eval_mode: bool = False,
    score_threshold: float = 0.5,
    max_iterations: int = 3,
    cve_title: str = "",
    cve_description: str = "",
    cve_faq: str = "",
    cve_cwe: str = "",
    cve_cvss: float = 0.0,
    cve_severity: str = "",
    added_functions: str = "",
    deleted_functions: str = "",
):
    if not input_dir.exists():
        print(f"[-] Input directory not found: {input_dir}")
        return 1

    md_files = list(input_dir.glob("*.md"))
    if not md_files:
        print(f"[-] No MD files found in {input_dir}")
        return 1

    if output_file is None:
        output_file = input_dir.parent / "analysis.md"

    cache_path = input_dir.parent / "analysis_cache.json"

    cmd = [
        sys.executable,
        str(UTILS_DIR / "llmanalyze.py"),
        "-i", str(input_dir),
        "-o", str(output_file),
        "--cache", str(cache_path),
        "--cve-id", cve_id,
        "--component-name", component_name,
        "--component-file", component_file,
        "--vuln-build", vuln_build,
        "--patched-build", patched_build,
        "--llm-backend", llm_backend,
        "--level-threshold", level_threshold,
        "--score-threshold", str(score_threshold),
        "--max-iterations", str(max_iterations),
    ]

    if cve_title:
        cmd += ["--cve-title", cve_title]
    if cve_description:
        cmd += ["--cve-description", cve_description]
    if cve_faq:
        cmd += ["--cve-faq", cve_faq]
    if cve_cwe:
        cmd += ["--cve-cwe", cve_cwe]
    if cve_severity:
        cmd += ["--cve-severity", cve_severity]
    cmd += ["--cve-cvss", str(cve_cvss)]
    if added_functions:
        cmd += ["--added-functions", added_functions]
    if deleted_functions:
        cmd += ["--deleted-functions", deleted_functions]

    if llm_model:
        cmd += ["--llm-model", llm_model]
    if llm_verbose:
        cmd.append("-v")
    if trigger_cmd:
        cmd += ["--trigger-cmd", trigger_cmd]
    if eval_mode:
        cmd.append("--eval")

    print(f"\n[*] Running LLM analysis on {len(md_files)} files ({llm_backend})...")
    import subprocess
    result = subprocess.run(cmd)
    return result.returncode


def parse_args():
    p = argparse.ArgumentParser(
        description="diffalayze v2 - Automated Binary Patch Diffing & LLM Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python diffalayze.py --cve CVE-2025-32706 -a -lb auto
  python diffalayze.py --cve CVE-2025-32706 -a -lb auto -w 11-23H2
  python diffalayze.py --filename clfs.sys --patch-month 2025-03 -a -lb auto
  python diffalayze.py --input-dir targets/cve-2025-32706/llm_input -lb auto
        """,
    )

    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--cve", help="CVE ID (e.g., CVE-2025-32706) - auto-resolves component and patch month")
    source.add_argument("--filename", help="Component filename (e.g., clfs.sys) - requires --patch-month")
    source.add_argument("--input-dir", type=Path, help="Analyze existing MD files only (skip download+diff)")

    p.add_argument("--patch-month", help="Patch month YYYY-MM (required with --filename)")
    p.add_argument("-w", "--windows-version", default=DEFAULT_WINDOWS_VERSION,
                   help=f"Windows version for winbindex (default: {DEFAULT_WINDOWS_VERSION})")

    p.add_argument("-a", "--analyze", action="store_true",
                   help="Run LLM analysis after diffing")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Verbose output")

    p.add_argument("-lb", "--llm-backend", default="auto",
                   choices=["auto", "local", "ollama", "openai", "anthropic"],
                   help="LLM backend (default: auto)")
    p.add_argument("-lm", "--llm-model", help="LLM model name")
    p.add_argument("-lv", "--llm-verbose", action="store_true",
                   help="Verbose LLM output")
    p.add_argument("-ltc", "--llm-trigger-cmd", help="Command to run if severity threshold met")
    p.add_argument("-llt", "--llm-level-threshold", default="HIGH",
                   choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                   help="Minimum level to trigger command (default: HIGH)")

    p.add_argument("--ghidra-path", help="Path to Ghidra installation directory (overrides GHIDRA_INSTALL_DIR env var)")

    p.add_argument("--eval", action="store_true",
                   help="Multi-model eval mode (generate reports with multiple models)")
    p.add_argument("--score-threshold", type=float, default=0.5,
                   help="Minimum score to include in analysis (default: 0.5)")
    p.add_argument("--max-iterations", type=int, default=3,
                   help="Max refinement iterations (default: 3)")

    p.add_argument("--component-name", default="", help="Override component name for prompts")
    p.add_argument("--component-file", default="", help="Override component filename for prompts")
    p.add_argument("--vuln-build", default="", help="Override vulnerable build version for prompts")
    p.add_argument("--patched-build", default="", help="Override patched build version for prompts")

    return p.parse_args()


if __name__ == "__main__":
    banner()
    args = parse_args()

    if args.cve:
        rc = run_autodiff_cve(
            cve_id=args.cve,
            windows_version=args.windows_version,
            analyze=args.analyze,
            llm_backend=args.llm_backend,
            llm_model=args.llm_model,
            llm_verbose=args.llm_verbose,
            trigger_cmd=args.llm_trigger_cmd,
            level_threshold=args.llm_level_threshold,
            verbose=args.verbose,
            ghidra_path=args.ghidra_path,
            eval_mode=args.eval,
            score_threshold=args.score_threshold,
            max_iterations=args.max_iterations,
        )

    elif args.filename:
        if not args.patch_month:
            print("[-] --patch-month is required when using --filename")
            sys.exit(1)
        import re
        if not re.match(r"^\d{4}-\d{2}$", args.patch_month):
            print("[-] Invalid patch month format. Use YYYY-MM")
            sys.exit(1)

        rc = run_autodiff_manual(
            filename=args.filename,
            patch_month=args.patch_month,
            windows_version=args.windows_version,
            analyze=args.analyze,
            llm_backend=args.llm_backend,
            llm_model=args.llm_model,
            llm_verbose=args.llm_verbose,
            trigger_cmd=args.llm_trigger_cmd,
            level_threshold=args.llm_level_threshold,
            verbose=args.verbose,
            ghidra_path=args.ghidra_path,
            eval_mode=args.eval,
            score_threshold=args.score_threshold,
            max_iterations=args.max_iterations,
        )

    elif args.input_dir:
        rc = run_analyze_only(
            input_dir=args.input_dir,
            output_file=None,
            llm_backend=args.llm_backend,
            llm_model=args.llm_model,
            llm_verbose=args.llm_verbose,
            trigger_cmd=args.llm_trigger_cmd,
            level_threshold=args.llm_level_threshold,
            cve_id=args.input_dir.parent.name,
            component_name=args.component_name or args.input_dir.parent.name,
            component_file=args.component_file or "",
            vuln_build=args.vuln_build or "unknown",
            patched_build=args.patched_build or "unknown",
            eval_mode=args.eval,
            score_threshold=args.score_threshold,
            max_iterations=args.max_iterations,
        )
    else:
        print("[-] Must specify --cve, --filename, or --input-dir")
        rc = 1

    sys.exit(rc or 0)
