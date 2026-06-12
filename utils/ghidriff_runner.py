#!/usr/bin/env python3
"""
Ghidriff Runner - Executes local Ghidriff for binary patch diffing.

Runs Ghidriff (Ghidra Binary Diffing Engine) locally to produce side-by-side
diff output that includes pseudocode for changed functions.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional


GHIDRA_DOWNLOAD_URL = "https://ghidra-sre.org/"


def check_ghidriff_installed() -> bool:
    if shutil.which("ghidriff"):
        return True
    try:
        result = subprocess.run(
            [sys.executable, "-m", "ghidriff", "--help"],
            capture_output=True, timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


def _normalize_ghidra_dir(path: Path) -> Path:
    """If the path contains a single nested ghidra_* subdir, return that instead."""
    if path.is_dir():
        nested = [d for d in path.iterdir() if d.is_dir() and d.name.lower().startswith("ghidra_")]
        if nested:
            return sorted(nested, reverse=True)[0].resolve()
    return path.resolve()


def check_ghidra_install_dir(ghidra_path: Optional[str] = None) -> Optional[str]:
    if ghidra_path:
        p = Path(ghidra_path)
        if p.exists():
            return str(_normalize_ghidra_dir(p))
        print(f"  [!] Specified Ghidra path does not exist: {ghidra_path}")
        return None

    for var in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME", "GHIDRA_DIR"):
        val = os.environ.get(var)
        if val:
            p = Path(val)
            if p.exists():
                return str(_normalize_ghidra_dir(p))

    common_paths = [
        Path(r"C:\ghidra"),
        Path(r"C:\tools\ghidra"),
        Path.home() / "ghidra",
    ]
    for p in common_paths:
        if p.exists():
            return str(_normalize_ghidra_dir(p))

    candidates = [
        Path.home() / ".ghidra",
        Path.home() / "Downloads",
        Path.home() / "Desktop",
    ]
    for base in candidates:
        if base.exists():
            for child in sorted(base.iterdir(), reverse=True):
                if child.is_dir() and child.name.lower().startswith("ghidra_"):
                    root = child.resolve()
                    nested = [d for d in root.iterdir() if d.is_dir() and d.name.lower().startswith("ghidra_")]
                    if nested:
                        root = sorted(nested, reverse=True)[0].resolve()
                    return str(root)

    return None


def print_ghidra_setup_guide(old_path: Path, new_path: Path, target_dir: Path):
    print()
    print("  ╔══════════════════════════════════════════════════════════════╗")
    print("  ║  Ghidra/Ghidriff is not installed or misconfigured         ║")
    print("  ╠══════════════════════════════════════════════════════════════╣")
    print("  ║  Option 1: Install Ghidra + Ghidriff                       ║")
    print("  ║   1. Download Ghidra from: ghidra-sre.org                  ║")
    print("  ║   2. Extract to e.g. C:\\ghidra\\ghidra_11.4.2_PUBLIC        ║")
    print("  ║   3. pip install ghidriff                                  ║")
    print("  ║   4. set GHIDRA_INSTALL_DIR=C:\\ghidra\\ghidra_11.4.2_PUBLIC ║")
    print("  ║   5. Re-run this command                                   ║")
    print("  ║                                                            ║")
    print("  ║  Option 2: Use existing diff files (no Ghidra needed)      ║")
    print("  ║   Place .md diff files (from BinDiff, manual IDA, etc.)    ║")
    print("  ║   in this directory:                                       ║")
    print(f"  ║     {target_dir / 'llm_input'}                 ║")
    print("  ║   Then run:                                               ║")
    print(f"  ║     python diffalayze.py --input-dir \"{target_dir / 'llm_input'}\" -a  ║")
    print("  ║                                                            ║")
    print("  ║  Option 3: Run Ghidriff manually (if Ghidra is installed)  ║")
    print(f"  ║     ghidriff --sxs \"{old_path}\" \"{new_path}\"     ║")
    print(f"  ║     Copy .md files to: {target_dir / 'llm_input'}         ║")
    print("  ╚══════════════════════════════════════════════════════════════╝")
    print()


def run_ghidriff(
    old_path: Path,
    new_path: Path,
    output_dir: Path,
    sxs: bool = True,
    verbose: bool = False,
    ghidra_path: Optional[str] = None,
) -> Optional[Path]:
    if not check_ghidriff_installed():
        print_ghidra_setup_guide(old_path, new_path, output_dir.parent)
        return None

    ghidra_dir = check_ghidra_install_dir(ghidra_path)
    if not ghidra_dir:
        print("  [!] Ghidra installation directory not found.")
        print_ghidra_setup_guide(old_path, new_path, output_dir.parent)
        return None

    output_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GHIDRA_INSTALL_DIR"] = ghidra_dir

    ghidriff_exe = shutil.which("ghidriff")
    if ghidriff_exe:
        cmd = [ghidriff_exe, str(old_path), str(new_path), "--output-path", str(output_dir)]
    else:
        cmd = [sys.executable, "-m", "ghidriff", str(old_path), str(new_path), "--output-path", str(output_dir)]

    if sxs:
        cmd.append("--sxs")

    print(f"[*] Running Ghidriff...")
    print(f"    Old: {old_path.name}")
    print(f"    New: {new_path.name}")
    print(f"    Ghidra: {ghidra_dir}")
    print(f"    Output: {output_dir}")

    try:
        result = subprocess.run(
            cmd, env=env,
            stdout=None if verbose else subprocess.DEVNULL,
            stderr=None if verbose else subprocess.PIPE,
            timeout=1800,
        )
        if result.returncode != 0:
            stderr_text = ""
            if result.stderr:
                stderr_text = result.stderr.decode(errors="replace") if isinstance(result.stderr, bytes) else result.stderr
            raise RuntimeError(f"Ghidriff failed (exit {result.returncode}): {stderr_text[:500]}")
    except FileNotFoundError:
        print("  [!] ghidriff executable not found in PATH or python module")
        print_ghidra_setup_guide(old_path, new_path, output_dir.parent)
        return None
    except subprocess.TimeoutExpired:
        print("  [!] Ghidriff timed out after 30 minutes")
        return None

    md_files = list(output_dir.glob("*.md"))
    html_files = list(output_dir.rglob("*.html"))
    if md_files or html_files:
        print(f"[+] Ghidriff complete: {len(md_files)} MD files, {len(html_files)} HTML files")
    else:
        print(f"[!] Ghidriff completed but no output files found in {output_dir}")

    return output_dir
