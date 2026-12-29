#!/usr/bin/env python3
"""One-time interactive installer for termux-mcp (Pure Python + Alpine ngrok).

Run once on Android Termux:
    python setup.py
After setup, start anytime by typing:
    mcp
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_DIR = Path.home() / ".termux_mcp"
CONFIG_FILE = CONFIG_DIR / "config.json"
BASHRC = Path.home() / ".bashrc"
NGROK_ARM64_URL = "https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-arm64.tgz"


def _is_valid_folder_input(raw: str) -> bool:
    """Reject accidental pasted shell commands or control chars in Safe Folder path."""
    if not raw:
        return True
    if any(ch in raw for ch in ("\r", "\n", "\x00", ";", "|", "&")):
        return False
    low = raw.lower()
    if low.startswith("source ") or low.startswith("python ") or low.startswith("cd "):
        return False
    if "~" in raw and not raw.startswith("~/") and raw != "~":
        return False
    return True


def _clean_domain(raw: str) -> str:
    s = raw.strip().replace("\r", "").replace("\n", "")
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    s = s.split("/", 1)[0].strip()
    return s


def _ensure_termux_alpine_ngrok(token: str) -> None:
    if not shutil.which("proot-distro"):
        print("[1/3] Installing proot-distro...")
        subprocess.check_call(["pkg", "install", "-y", "proot-distro"])
    else:
        print("[1/3] proot-distro already installed.")

    alpine_check = subprocess.run(
        ["proot-distro", "login", "alpine", "--", "echo", "ok"],
        capture_output=True,
        text=True,
    )
    if alpine_check.returncode != 0:
        print("[2/3] Installing lightweight Alpine container (~12 MB)...")
        subprocess.check_call(["proot-distro", "install", "alpine"])
    else:
        print("[2/3] Alpine container already installed.")

    print("[3/3] Ensuring ngrok inside Alpine & saving Authtoken...")
    install_sh = (
        "command -v ngrok >/dev/null 2>&1 || ("
        "apk add --no-cache wget tar gcompat && "
        f"wget -qO /tmp/ngrok.tgz {NGROK_ARM64_URL} && "
        "tar -xzf /tmp/ngrok.tgz -C /usr/local/bin && rm -f /tmp/ngrok.tgz"
        ")"
    )
    subprocess.check_call(["proot-distro", "login", "alpine", "--", "sh", "-c", install_sh])
    if token:
        subprocess.check_call(["proot-distro", "login", "alpine", "--", "ngrok", "config", "add-authtoken", token])


def _install_aliases() -> None:
    marker = "# termux-mcp aliases"
    block = (
        f"\n{marker}\n"
        f"alias mcp='python3 {ROOT}/mcp_cli.py start'\n"
        f"alias mcp-stop='python3 {ROOT}/mcp_cli.py stop'\n"
        f"alias mcp-status='python3 {ROOT}/mcp_cli.py status'\n"
        f"alias mcp-config='python3 {ROOT}/mcp_cli.py config'\n"
        f"alias mcp-upgrade='python3 {ROOT}/mcp_cli.py upgrade'\n"
        f"alias mcp-about='python3 {ROOT}/mcp_cli.py about'\n"
        f"alias mcp-help='python3 {ROOT}/mcp_cli.py help'\n"
    )
    cur = BASHRC.read_text(encoding="utf-8") if BASHRC.is_file() else ""
    if marker not in cur:
        BASHRC.write_text(cur + block, encoding="utf-8")
        print("Added aliases (mcp, mcp-stop, mcp-status, mcp-config, mcp-upgrade, mcp-about, mcp-help) to ~/.bashrc")
    else:
        added = []
        if "alias mcp-upgrade=" not in cur:
            cur += f"alias mcp-upgrade='python3 {ROOT}/mcp_cli.py upgrade'\n"
            added.append("mcp-upgrade")
        if "alias mcp-about=" not in cur:
            cur += f"alias mcp-about='python3 {ROOT}/mcp_cli.py about'\n"
            added.append("mcp-about")
        if "alias mcp-help=" not in cur:
            cur += f"alias mcp-help='python3 {ROOT}/mcp_cli.py help'\n"
            added.append("mcp-help")
        if added:
            BASHRC.write_text(cur, encoding="utf-8")
            print(f"Added alias(es) {', '.join(added)} to ~/.bashrc")


def main() -> int:
    print("=== termux-mcp One-Time Setup ===")
    print("Zero pip installs · Pure Python stdlib · ~12 MB Alpine ngrok\n")

    existing = {}
    if CONFIG_FILE.is_file():
        try:
            existing = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    default_folder = existing.get("folder") or str(ROOT / "sandbox")
    while True:
        raw_folder = input(f"Safe Folder path [{default_folder}]: ").strip()
        if not _is_valid_folder_input(raw_folder):
            print("Invalid folder path (looks like a pasted command). Press Enter for default or enter a clean path.")
            continue
        folder = raw_folder or default_folder
        break
    Path(folder).expanduser().resolve().mkdir(parents=True, exist_ok=True)

    default_domain = existing.get("domain") or ""
    domain_raw = input(f"ngrok Static Domain (e.g. name.ngrok-free.dev) [{default_domain}]: ").strip() or default_domain
    domain = _clean_domain(domain_raw)
    if not domain or "." not in domain or " " in domain:
        print("ERROR: A valid static domain (e.g. name.ngrok-free.dev) is required.")
        return 1

    token = input("ngrok Authtoken (leave blank to keep existing): ").strip()
    allow_c_raw = input("Allow run_command inside Safe Folder? [y/N]: ").strip().lower()
    allow_console = allow_c_raw in ("y", "yes")

    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(
        json.dumps(
            {
                "folder": str(Path(folder).expanduser().resolve()),
                "domain": domain,
                "port": 8001,
                "allowConsole": allow_console,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass

    if shutil.which("pkg"):
        _ensure_termux_alpine_ngrok(token)
    else:
        print("Note: 'pkg' not detected (non-Termux host). Configure ngrok manually.")

    _install_aliases()
    print("\nSetup complete! Run these two lines now:")
    print("  source ~/.bashrc")
    print("  mcp")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
