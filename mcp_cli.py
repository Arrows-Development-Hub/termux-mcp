#!/usr/bin/env python3
"""One-command daily controller for termux-mcp: `mcp`, `mcp stop`, `mcp status`, `mcp config`."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_VERSION_FILE = ROOT / "VERSION"
VERSION = _VERSION_FILE.read_text(encoding="utf-8").strip() if _VERSION_FILE.is_file() else "1.1.0"
CONFIG_DIR = Path.home() / ".termux_mcp"
CONFIG_FILE = CONFIG_DIR / "config.json"
STATE_FILE = CONFIG_DIR / "state.json"
PIDS_FILE = CONFIG_DIR / "pids.json"
SERVER_LOG = CONFIG_DIR / "server.log"
NGROK_LOG = CONFIG_DIR / "ngrok.log"


def _load_json(path: Path, default):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _save_json(path: Path, data) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


def _pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _kill_pid(pid: int | None) -> None:
    if not pid or not _pid_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(10):
            if not _pid_alive(pid):
                return
            time.sleep(0.15)
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def cmd_stop() -> int:
    pids = _load_json(PIDS_FILE, {})
    _kill_pid(pids.get("server"))
    _kill_pid(pids.get("ngrok"))
    cfg = _load_json(CONFIG_FILE, {})
    domain = str(cfg.get("domain") or "").strip()
    if domain and shutil.which("proot-distro"):
        subprocess.run(["pkill", "-f", f"ngrok http --url={domain}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("termux-wake-unlock"):
        subprocess.run(["termux-wake-unlock"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _save_json(PIDS_FILE, {})
    _save_json(STATE_FILE, {"running": False})
    print("termux-mcp stopped.")
    return 0


def cmd_status() -> int:
    pids = _load_json(PIDS_FILE, {})
    st = _load_json(STATE_FILE, {})
    srv_up = _pid_alive(pids.get("server"))
    ng_up = _pid_alive(pids.get("ngrok"))
    print(f"Server : {'RUNNING' if srv_up else 'STOPPED'} (pid={pids.get('server')})")
    print(f"ngrok  : {'RUNNING' if ng_up else 'STOPPED'} (pid={pids.get('ngrok')})")
    if srv_up and st.get("mcpUrl"):
        print(f"MCP URL      : {st['mcpUrl']}")
        print(f"PIN          : {st.get('pin', '')}")
        print(f"Client ID    : {st.get('clientId', '')}")
        print(f"Client Secret: {st.get('clientSecret', '')}")
        print(f"Folder       : {st.get('folder', '')}")
    return 0


def cmd_start() -> int:
    cfg = _load_json(CONFIG_FILE, {})
    if not cfg or not cfg.get("domain"):
        print("Not configured yet. Run: python setup.py")
        return 1

    # Stop any previous instance cleanly so ports & PINs never collide
    cmd_stop()
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    port = int(cfg.get("port") or 8001)
    domain = str(cfg["domain"]).strip()
    folder = str(cfg.get("folder") or (ROOT / "sandbox"))
    allow_console = bool(cfg.get("allowConsole", False))
    public_url = f"https://{domain}"

    if shutil.which("termux-wake-lock"):
        subprocess.run(["termux-wake-lock"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    srv_cmd = [
        sys.executable,
        "-u",
        str(ROOT / "server.py"),
        "--port",
        str(port),
        "--public-url",
        public_url,
        "--folder",
        folder,
    ]
    if allow_console:
        srv_cmd.append("--allow-console")

    srv_log_f = open(SERVER_LOG, "w", encoding="utf-8")
    srv_proc = subprocess.Popen(srv_cmd, stdout=srv_log_f, stderr=subprocess.STDOUT, start_new_session=True)

    ng_log_f = open(NGROK_LOG, "w", encoding="utf-8")
    if shutil.which("proot-distro"):
        ng_cmd = ["proot-distro", "login", "alpine", "--", "ngrok", "http", f"--url={domain}", str(port)]
    else:
        ng_cmd = ["ngrok", "http", f"--url={domain}", str(port)]
    ng_proc = subprocess.Popen(ng_cmd, stdout=ng_log_f, stderr=subprocess.STDOUT, start_new_session=True)

    _save_json(PIDS_FILE, {"server": srv_proc.pid, "ngrok": ng_proc.pid})

    # Wait briefly for state.json to appear with the fresh PIN
    st = {}
    for _ in range(25):
        if srv_proc.poll() is not None:
            print("Server failed to start. Check log:", SERVER_LOG)
            return 1
        st = _load_json(STATE_FILE, {})
        if st.get("running") and st.get("pin"):
            break
        time.sleep(0.2)

    print("")
    print(f"=== termux-mcp v{VERSION} is LIVE · Arrow's Development Hub ===")
    print(f"MCP Server URL : {public_url}/mcp")
    print(f"Approval PIN   : {st.get('pin', '(check ~/.termux_mcp/state.json)')}")
    print(f"OAuth ClientID : {st.get('clientId', '')}")
    print(f"Client Secret  : {st.get('clientSecret', '')}")
    print(f"Safe Folder    : {folder}")
    print(f"Console Tool   : {'ENABLED' if allow_console else 'DISABLED'}")
    print("Tip            : Open Gemini/Claude/ChatGPT in your browser (or 'Add to Home screen')")
    print("                 and paste the MCP Server URL above. Type 'mcp-help' for all commands.")
    print("Stop command   : mcp-stop")
    print(f"Logs           : {SERVER_LOG} | {NGROK_LOG}")
    return 0


def cmd_upgrade() -> int:
    print(f"Updating termux-mcp from Git ({ROOT})...")
    rc = subprocess.call(["git", "-C", str(ROOT), "pull"])
    if rc != 0:
        print("git pull failed.")
        return rc
    return cmd_start()


def cmd_about() -> int:
    print(
        f"termux-mcp v{VERSION}\n"
        "Built by : Arrow's Development Hub (SHAYAK-ARROW)\n"
        "GitHub   : https://github.com/Arrows-Development-Hub/termux-mcp\n"
        "License  : MIT"
    )
    return 0


def cmd_help() -> int:
    print(
        f"=== termux-mcp v{VERSION} Command Manual ===\n"
        "  mcp          Start Alpine ngrok + MCP server (shows URL, PIN, Client ID & Secret)\n"
        "  mcp-status   Show running status, MCP URL, current PIN & Safe Folder\n"
        "  mcp-stop     Stop both ngrok and MCP server cleanly\n"
        "  mcp-config   Change Safe Folder, ngrok domain, authtoken, or run_command permission\n"
        "  mcp-upgrade  Pull latest updates from GitHub and restart mcp\n"
        "  mcp-about    Show version, author & repository info\n"
        "  mcp-help     Show this command manual\n"
        "\n"
        "Paths:\n"
        f"  Config     : {CONFIG_FILE}\n"
        f"  Server Log : {SERVER_LOG}\n"
        f"  ngrok Log  : {NGROK_LOG}\n"
        "\n"
        "Update:\n"
        f"  cd {ROOT} && git pull && mcp"
    )
    return 0


def main() -> int:
    action = (sys.argv[1] if len(sys.argv) > 1 else "start").lower()
    if action == "start":
        return cmd_start()
    if action == "stop":
        return cmd_stop()
    if action == "status":
        return cmd_status()
    if action == "config":
        return subprocess.call([sys.executable, str(ROOT / "setup.py")])
    if action == "upgrade":
        return cmd_upgrade()
    if action in ("about", "version", "-v", "--version"):
        return cmd_about()
    if action in ("help", "-h", "--help"):
        return cmd_help()
    return cmd_help()


if __name__ == "__main__":
    raise SystemExit(main())
