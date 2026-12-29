#!/usr/bin/env python3
"""Pure-Python Stdlib MCP Server + OAuth 2.1 (PKCE + DCR) for Android Termux.

Zero third-party packages required — no pydantic, no Rust compilation!
Implements:
  - /.well-known/oauth-authorization-server
  - /.well-known/oauth-protected-resource (/mcp)
  - POST /register  (Dynamic Client Registration)
  - GET  /authorize -> /approve (6-digit PIN, Approve FIRST so Enter approves)
  - POST /token     (Authorization Code + PKCE S256)
  - POST /mcp       (Streamable HTTP JSON-RPC 2.0: initialize, tools/list, tools/call)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

CONFIG_DIR = Path.home() / ".termux_mcp"
TOKENS_FILE = CONFIG_DIR / "tokens.json"
REFRESH_TOKENS_FILE = CONFIG_DIR / "refresh_tokens.json"
CLIENTS_FILE = CONFIG_DIR / "clients.json"
STATE_FILE = CONFIG_DIR / "state.json"
_VERSION_FILE = Path(__file__).resolve().parent / "VERSION"
VERSION = _VERSION_FILE.read_text(encoding="utf-8").strip() if _VERSION_FILE.is_file() else "1.1.0"

LOCK = threading.Lock()
PENDING_AUTH: dict[str, dict] = {}
LAST_REDIRECT: dict[str, tuple[str, float]] = {}
AUTH_CODES: dict[str, dict] = {}
PIN_MAX_ATTEMPTS = 5
PIN_LOCKOUT_SEC = 300
PIN_FAIL_TIMES: list[float] = []
PIN_LOCKED_UNTIL: float = 0.0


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


def _normalize_url(raw: str) -> str:
    s = (raw or "").strip().rstrip("/")
    if s.endswith("/mcp"):
        s = s[:-4]
    return s


def _safe_path(root: Path, rel: str) -> Path:
    clean = (rel or ".").strip().replace("\\", "/")
    if clean in ("", "."):
        return root
    if ".." in clean.split("/"):
        raise ValueError("Blocked: parent-directory traversal ('..') is not allowed.")
    target = (root / clean.lstrip("/")).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Blocked: path is outside Safe Folder ({root}).") from exc
    return target


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _validate_command(cmd: str, root: Path) -> None:
    """Best-effort guard blocking obvious parent/home/outside-root traversal in run_command."""
    if re.search(r"(^|[\s'\"=/])(\.\.)([\s'\"/]|$)", cmd):
        raise ValueError("Blocked by sandbox policy: '..' parent-directory traversal is not allowed.")
    if re.search(r"(^|[\s'\"=])~([/\s'\"]|$)", cmd):
        raise ValueError("Blocked by sandbox policy: home directory ('~') access is not allowed.")
    for m in re.findall(r"(?:^|[\s'\"=])(/[A-Za-z0-9_.\-/]+)", cmd):
        if m.startswith("/dev/null"):
            continue
        try:
            Path(m).resolve().relative_to(root)
        except ValueError as exc:
            raise ValueError(f"Blocked by sandbox policy: path '{m}' is outside Safe Folder ({root}).") from exc


class McpWorkspace:
    def __init__(self, root: Path, allow_console: bool):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.allow_console = allow_console

    def tool_definitions(self) -> list[dict]:
        tools = [
            {
                "name": "list_files",
                "description": "List files and folders inside the Safe Folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"subdir": {"type": "string", "description": "Relative subdirectory (default '.')"}},
                },
            },
            {
                "name": "read_file",
                "description": "Read a text file inside the Safe Folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "start_line": {"type": "integer", "default": 1},
                        "end_line": {"type": "integer", "default": 200},
                    },
                    "required": ["path"],
                },
            },
            {
                "name": "write_file",
                "description": "Create or overwrite a text file inside the Safe Folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["path", "content"],
                },
            },
            {
                "name": "edit_file",
                "description": "Replace exact text inside a file in the Safe Folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "target": {"type": "string"},
                        "replacement": {"type": "string"},
                    },
                    "required": ["path", "target", "replacement"],
                },
            },
            {
                "name": "search_text",
                "description": "Search for a text string across files in the Safe Folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "subdir": {"type": "string", "default": "."},
                    },
                    "required": ["query"],
                },
            },
        ]
        if self.allow_console:
            tools.append({
                "name": "run_command",
                "description": "Run a shell command strictly inside the Safe Folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string"},
                        "timeout_sec": {"type": "integer", "default": 60},
                    },
                    "required": ["command"],
                },
            })
        return tools

    def call_tool(self, name: str, args: dict) -> dict:
        if name == "list_files":
            base = _safe_path(self.root, str(args.get("subdir") or "."))
            if not base.is_dir():
                return {"error": f"Not a directory: {args.get('subdir')}"}
            items = []
            for p in sorted(base.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))[:200]:
                items.append({"name": p.name, "type": "dir" if p.is_dir() else "file", "size": p.stat().st_size if p.is_file() else 0})
            return {"root": str(self.root), "items": items}

        if name == "read_file":
            p = _safe_path(self.root, str(args.get("path") or ""))
            if not p.is_file():
                return {"error": f"File not found: {args.get('path')}"}
            start = max(1, int(args.get("start_line") or 1))
            end = max(start, int(args.get("end_line") or 200))
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            snippet = "\n".join(lines[start - 1 : end])
            return {"path": str(p.relative_to(self.root)), "total_lines": len(lines), "content": snippet[:30000]}

        if name == "write_file":
            p = _safe_path(self.root, str(args.get("path") or ""))
            p.parent.mkdir(parents=True, exist_ok=True)
            content = str(args.get("content") or "")
            p.write_text(content, encoding="utf-8")
            return {"ok": True, "path": str(p.relative_to(self.root)), "bytes": len(content.encode("utf-8"))}

        if name == "edit_file":
            p = _safe_path(self.root, str(args.get("path") or ""))
            if not p.is_file():
                return {"error": f"File not found: {args.get('path')}"}
            target = str(args.get("target") or "")
            repl = str(args.get("replacement") or "")
            text = p.read_text(encoding="utf-8")
            if target not in text:
                return {"error": "Target text not found in file."}
            count = text.count(target)
            p.write_text(text.replace(target, repl), encoding="utf-8")
            return {"ok": True, "path": str(p.relative_to(self.root)), "replacements": count}

        if name == "search_text":
            query = str(args.get("query") or "").lower()
            if not query:
                return {"error": "Empty query."}
            base = _safe_path(self.root, str(args.get("subdir") or "."))
            hits = []
            for fp in base.rglob("*"):
                if not fp.is_file() or fp.stat().st_size > 1_000_000:
                    continue
                try:
                    for idx, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                        if query in line.lower():
                            hits.append({"path": str(fp.relative_to(self.root)), "line": idx, "text": line[:200]})
                            if len(hits) >= 50:
                                return {"hits": hits, "truncated": True}
                except Exception:
                    continue
            return {"hits": hits, "truncated": False}

        if name == "run_command":
            if not self.allow_console:
                return {"error": "run_command is disabled in config."}
            cmd = str(args.get("command") or "").strip()
            if not cmd:
                return {"error": "Empty command."}
            try:
                _validate_command(cmd, self.root)
            except ValueError as exc:
                return {"error": str(exc)}
            timeout = max(1, min(180, int(args.get("timeout_sec") or 60)))
            try:
                proc = subprocess.run(
                    cmd,
                    shell=True,
                    cwd=str(self.root),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                return {
                    "returncode": proc.returncode,
                    "stdout": (proc.stdout or "")[-12000:],
                    "stderr": (proc.stderr or "")[-6000:],
                }
            except subprocess.TimeoutExpired:
                return {"error": f"Command timed out after {timeout}s."}

        return {"error": f"Unknown tool: {name}"}


class AppState:
    def __init__(self, public_url: str, port: int, workspace: McpWorkspace):
        self.public_url = _normalize_url(public_url) or f"http://127.0.0.1:{port}"
        self.port = port
        self.workspace = workspace
        self.pin = f"{secrets.randbelow(900000) + 100000}"
        self.clients: dict[str, dict] = _load_json(CLIENTS_FILE, {})
        self.tokens: dict[str, dict] = _load_json(TOKENS_FILE, {})
        self.refresh_tokens: dict[str, dict] = _load_json(REFRESH_TOKENS_FILE, {})
        # Ensure a persistent default OAuth client exists for UIs that ask for Client ID/Secret
        default_cid = None
        for cid, rec in self.clients.items():
            if rec.get("is_default"):
                default_cid = cid
                break
        if not default_cid:
            default_cid = "termux-mcp-" + secrets.token_hex(6)
            self.clients[default_cid] = {
                "client_id": default_cid,
                "client_secret": secrets.token_urlsafe(24),
                "client_name": "termux-mcp (Default Client)",
                "redirect_uris": [],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
                "is_default": True,
            }
            self.save_clients()
        self.default_client_id = default_cid
        self.default_client_secret = self.clients[default_cid]["client_secret"]

    def save_clients(self) -> None:
        _save_json(CLIENTS_FILE, self.clients)

    def _prune_expired(self, max_age_sec: int = 86400 * 30) -> None:
        cutoff = time.time() - max_age_sec
        self.tokens = {k: v for k, v in self.tokens.items() if float(v.get("created_at") or 0) >= cutoff}
        self.refresh_tokens = {k: v for k, v in self.refresh_tokens.items() if float(v.get("created_at") or 0) >= cutoff}

    def save_tokens(self) -> None:
        self._prune_expired()
        _save_json(TOKENS_FILE, self.tokens)

    def save_refresh_tokens(self) -> None:
        self._prune_expired()
        _save_json(REFRESH_TOKENS_FILE, self.refresh_tokens)

    def write_state(self) -> None:
        _save_json(STATE_FILE, {
            "running": True,
            "pid": os.getpid(),
            "port": self.port,
            "publicUrl": self.public_url,
            "mcpUrl": f"{self.public_url}/mcp",
            "pin": self.pin,
            "clientId": self.default_client_id,
            "clientSecret": self.default_client_secret,
            "folder": str(self.workspace.root),
            "allowConsole": self.workspace.allow_console,
            "startedAt": time.time(),
        })


def _approve_html(req_id: str, client_name: str, cb_host: str, folder: str, allow_console: bool, error: str = "") -> bytes:
    err_block = f'<div class="err">{html.escape(error)}</div>' if error else ""
    tools = "list_files, read_file, search_text, edit_file, write_file" + (", run_command" if allow_console else "")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve Termux MCP</title>
<style>
  body{{margin:0;background:#0b0f17;color:#e5e7eb;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:18px}}
  .card{{width:100%;max-width:440px;background:#111827;border:1px solid #1f2937;border-radius:14px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.5)}}
  h1{{margin:0 0 8px;font-size:19px}} p{{margin:0 0 14px;font-size:13px;color:#9ca3af;line-height:1.5}}
  .box{{background:#0b0f17;border:1px solid #1f2937;border-radius:10px;padding:12px;font-size:12px;color:#cbd5e1;line-height:1.55;margin-bottom:14px;word-break:break-all}}
  .err{{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.4);color:#fca5a5;padding:9px 11px;border-radius:8px;font-size:12.5px;margin-bottom:12px}}
  input{{width:100%;box-sizing:border-box;padding:11px;border-radius:9px;border:1px solid #374151;background:#0b0f17;color:#fff;font-size:18px;letter-spacing:5px;text-align:center;margin-bottom:12px}}
  .row{{display:flex;gap:10px}}
  button{{flex:1;padding:11px;border-radius:9px;border:none;font-weight:600;font-size:13.5px;cursor:pointer}}
  .approve{{background:#2563eb;color:#fff}} .deny{{background:#1f2937;color:#cbd5e1;border:1px solid #374151}}
</style></head>
<body><form class="card" method="POST" action="/approve" onsubmit="if(this.dataset.sent) return false; this.dataset.sent='1'; setTimeout(()=>this.querySelectorAll('button').forEach(b=>b.disabled=true), 10);">
  <h1>Connect AI to Your Phone</h1>
  <p>Enter the 6-digit approval PIN shown in Termux to grant scoped access to your Safe Folder.</p>
  {err_block}
  <div class="box">
    <b>Client:</b> {html.escape(client_name)}<br>
    <b>Callback:</b> {html.escape(cb_host)}<br>
    <b>Safe Folder:</b> {html.escape(folder)}<br>
    <b>Tools:</b> {html.escape(tools)}
  </div>
  <input type="hidden" name="req_id" value="{html.escape(req_id)}">
  <input name="pin" inputmode="numeric" maxlength="6" placeholder="6-digit PIN" autofocus autocomplete="off">
  <div class="row">
    <button class="approve" type="submit" name="action" value="approve">Approve &amp; Connect</button>
    <button class="deny" type="submit" name="action" value="deny">Deny</button>
  </div>
</form></body></html>"""
    return page.encode("utf-8")


def make_handler(app: AppState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            try:
                print(f"[{time.strftime('%H:%M:%S')}] {fmt % args}", flush=True)
            except Exception:
                pass

        def _send_bytes(self, code: int, body: bytes, ctype: str, extra_headers: dict | None = None) -> None:
            try:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                pass

        def _send_json(self, code: int, payload: dict, extra_headers: dict | None = None) -> None:
            self._send_bytes(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", extra_headers)

        def _redirect(self, url: str) -> None:
            self._send_bytes(302, b"", "text/plain", {"Location": url})

        def _read_body(self) -> bytes:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                chunks = []
                while True:
                    size_line = self.rfile.readline()
                    if not size_line:
                        break
                    size_str = size_line.split(b";", 1)[0].strip()
                    if not size_str:
                        continue
                    try:
                        chunk_size = int(size_str, 16)
                    except ValueError:
                        break
                    if chunk_size == 0:
                        # Consume trailing CRLF after final 0-size chunk
                        while True:
                            trailer = self.rfile.readline()
                            if trailer in (b"\r\n", b"\n", b""):
                                break
                        break
                    chunks.append(self.rfile.read(chunk_size))
                    self.rfile.readline()  # consume trailing CRLF
                return b"".join(chunks)
            n = int(self.headers.get("Content-Length") or "0")
            return self.rfile.read(n) if n > 0 else b""

        def _check_bearer(self) -> bool:
            auth = (self.headers.get("Authorization") or "").strip()
            if not auth.lower().startswith("bearer "):
                return False
            tok = auth[7:].strip()
            with LOCK:
                return tok in app.tokens

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Allow", "GET, POST, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.end_headers()

        def do_HEAD(self) -> None:
            path = urlparse(self.path).path
            if path == "/mcp" and not self._check_bearer():
                hdr = {"WWW-Authenticate": f'Bearer resource_metadata="{app.public_url}/.well-known/oauth-protected-resource/mcp"'}
                self.send_response(401)
                for k, v in hdr.items():
                    self.send_header(k, v)
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/health":
                self._send_json(200, {"ok": True, "publicUrl": app.public_url})
                return

            if path == "/mcp":
                if not self._check_bearer():
                    hdr = {"WWW-Authenticate": f'Bearer resource_metadata="{app.public_url}/.well-known/oauth-protected-resource/mcp"'}
                    self._send_json(401, {"error": "unauthorized"}, hdr)
                    return
                # Return a live SSE stream (200 text/event-stream) for Streamable HTTP clients like Gemini Web
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.send_header("X-Accel-Buffering", "no")
                    self.end_headers()
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    # Keep stream gently alive for up to 10 minutes or until client disconnects
                    for _ in range(40):
                        time.sleep(15)
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, OSError):
                    pass
                return

            if path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
                self._send_json(200, {
                    "resource": f"{app.public_url}/mcp",
                    "authorization_servers": [app.public_url],
                    "scopes_supported": ["mcp:tools"],
                    "bearer_methods_supported": ["header"],
                })
                return

            if path == "/.well-known/oauth-authorization-server":
                self._send_json(200, {
                    "issuer": app.public_url,
                    "authorization_endpoint": f"{app.public_url}/authorize",
                    "token_endpoint": f"{app.public_url}/token",
                    "registration_endpoint": f"{app.public_url}/register",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
                    "scopes_supported": ["mcp:tools"],
                })
                return

            if path == "/authorize":
                cid = (qs.get("client_id") or [""])[0]
                redir = (qs.get("redirect_uri") or [""])[0]
                state = (qs.get("state") or [""])[0]
                cc = (qs.get("code_challenge") or [""])[0]
                ccm = (qs.get("code_challenge_method") or ["S256"])[0]
                with LOCK:
                    client = app.clients.get(cid)
                if not client:
                    self._send_json(400, {"error": "invalid_request", "error_description": f"Client ID '{cid}' not found", "state": state})
                    return
                req_id = secrets.token_urlsafe(24)
                with LOCK:
                    PENDING_AUTH[req_id] = {
                        "client_id": cid,
                        "client_name": client.get("client_name") or cid,
                        "redirect_uri": redir,
                        "state": state,
                        "code_challenge": cc,
                        "code_challenge_method": ccm,
                        "created_at": time.time(),
                    }
                self._redirect(f"{app.public_url}/approve?req_id={req_id}")
                return

            if path == "/approve":
                req_id = (qs.get("req_id") or [""])[0]
                with LOCK:
                    pending = PENDING_AUTH.get(req_id)
                if not pending:
                    self._send_bytes(400, b"Invalid or expired authorization request.", "text/plain")
                    return
                cb_host = urlparse(pending["redirect_uri"]).hostname or pending["redirect_uri"]
                body = _approve_html(req_id, pending["client_name"], cb_host, str(app.workspace.root), app.workspace.allow_console)
                self._send_bytes(200, body, "text/html; charset=utf-8")
                return

            self._send_json(404, {"error": "not_found"})

        def do_DELETE(self) -> None:
            path = urlparse(self.path).path
            if path == "/mcp":
                if not self._check_bearer():
                    hdr = {"WWW-Authenticate": f'Bearer resource_metadata="{app.public_url}/.well-known/oauth-protected-resource/mcp"'}
                    self._send_json(401, {"error": "unauthorized"}, hdr)
                    return
                self._send_bytes(204, b"", "text/plain")
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            raw = self._read_body()

            if path == "/register":
                try:
                    data = json.loads(raw.decode("utf-8") or "{}")
                except Exception:
                    self._send_json(400, {"error": "invalid_client_metadata"})
                    return
                cid = secrets.token_urlsafe(16)
                csec = secrets.token_urlsafe(24)
                rec = {
                    "client_id": cid,
                    "client_secret": csec,
                    "client_name": str(data.get("client_name") or "MCP Web Client"),
                    "redirect_uris": data.get("redirect_uris") or [],
                    "grant_types": data.get("grant_types") or ["authorization_code", "refresh_token"],
                    "response_types": data.get("response_types") or ["code"],
                    "token_endpoint_auth_method": data.get("token_endpoint_auth_method") or "client_secret_post",
                }
                with LOCK:
                    app.clients[cid] = rec
                    app.save_clients()
                self._send_json(201, rec)
                return

            if path == "/approve":
                global PIN_LOCKED_UNTIL
                form = parse_qs(raw.decode("utf-8", errors="replace"))
                req_id = (form.get("req_id") or [""])[0]
                action = (form.get("action") or ["approve"])[0].lower()
                pin = (form.get("pin") or [""])[0].strip()
                now = time.time()
                with LOCK:
                    pending = PENDING_AUTH.get(req_id)
                    cached = LAST_REDIRECT.get(req_id)
                    locked_rem = int(PIN_LOCKED_UNTIL - now) if PIN_LOCKED_UNTIL > now else 0
                if not pending:
                    if cached and cached[1] > now:
                        self._redirect(cached[0])
                        return
                    self._send_bytes(400, b"Authorization request expired.", "text/plain")
                    return
                redir = pending["redirect_uri"]
                sep = "&" if "?" in redir else "?"
                if action != "approve":
                    with LOCK:
                        PENDING_AUTH.pop(req_id, None)
                    params = urlencode({"error": "access_denied", "error_description": "User denied MCP access.", "state": pending["state"]})
                    self._redirect(f"{redir}{sep}{params}")
                    return
                if locked_rem > 0:
                    cb_host = urlparse(redir).hostname or redir
                    body = _approve_html(req_id, pending["client_name"], cb_host, str(app.workspace.root), app.workspace.allow_console, error=f"Too many wrong PINs. Try again in {locked_rem}s.")
                    self._send_bytes(429, body, "text/html; charset=utf-8", {"Retry-After": str(locked_rem)})
                    return
                if not hmac.compare_digest(pin, app.pin):
                    with LOCK:
                        attempts = int(pending.get("attempts", 0)) + 1
                        pending["attempts"] = attempts
                        cutoff = now - PIN_LOCKOUT_SEC
                        PIN_FAIL_TIMES[:] = [t for t in PIN_FAIL_TIMES if t >= cutoff]
                        PIN_FAIL_TIMES.append(now)
                        if attempts >= PIN_MAX_ATTEMPTS or len(PIN_FAIL_TIMES) >= PIN_MAX_ATTEMPTS:
                            PENDING_AUTH.pop(req_id, None)
                            PIN_LOCKED_UNTIL = now + PIN_LOCKOUT_SEC
                            locked_out = True
                        else:
                            locked_out = False
                        left = max(0, PIN_MAX_ATTEMPTS - max(attempts, len(PIN_FAIL_TIMES)))
                    if locked_out:
                        self._send_bytes(429, b"Too many incorrect PIN attempts. Locked for 5 minutes.", "text/plain", {"Retry-After": str(PIN_LOCKOUT_SEC)})
                        return
                    cb_host = urlparse(redir).hostname or redir
                    body = _approve_html(req_id, pending["client_name"], cb_host, str(app.workspace.root), app.workspace.allow_console, error=f"Incorrect 6-digit PIN ({left} attempt(s) left).")
                    self._send_bytes(403, body, "text/html; charset=utf-8")
                    return
                with LOCK:
                    PIN_FAIL_TIMES.clear()
                    PIN_LOCKED_UNTIL = 0.0
                    PENDING_AUTH.pop(req_id, None)
                    code = secrets.token_urlsafe(24)
                    AUTH_CODES[code] = {**pending, "expires_at": now + 300}
                params = urlencode({"code": code, "state": pending["state"]})
                target_url = f"{redir}{sep}{params}"
                with LOCK:
                    LAST_REDIRECT[req_id] = (target_url, now + 60)
                self._redirect(target_url)
                return

            if path == "/token":
                ctype = (self.headers.get("Content-Type") or "").lower()
                if "application/json" in ctype:
                    try:
                        d = json.loads(raw.decode("utf-8") or "{}")
                    except Exception:
                        d = {}
                    grant = str(d.get("grant_type") or "")
                    code = str(d.get("code") or "")
                    verifier = str(d.get("code_verifier") or "")
                    refresh_tok = str(d.get("refresh_token") or "")
                else:
                    form = parse_qs(raw.decode("utf-8", errors="replace"))
                    grant = (form.get("grant_type") or [""])[0]
                    code = (form.get("code") or [""])[0]
                    verifier = (form.get("code_verifier") or [""])[0]
                    refresh_tok = (form.get("refresh_token") or [""])[0]

                if grant == "refresh_token":
                    if not refresh_tok:
                        self._send_json(400, {"error": "invalid_grant", "error_description": "Missing refresh_token."})
                        return
                    with LOCK:
                        rt_rec = app.refresh_tokens.pop(refresh_tok, None)
                        if not rt_rec:
                            self._send_json(400, {"error": "invalid_grant", "error_description": "Invalid or revoked refresh_token."})
                            return
                        access_tok = secrets.token_urlsafe(32)
                        new_refresh = secrets.token_urlsafe(32)
                        app.tokens[access_tok] = {"created_at": time.time(), "client_id": rt_rec.get("client_id", "")}
                        app.refresh_tokens[new_refresh] = {"created_at": time.time(), "client_id": rt_rec.get("client_id", "")}
                        app.save_tokens()
                        app.save_refresh_tokens()
                    self._send_json(200, {
                        "access_token": access_tok,
                        "token_type": "Bearer",
                        "expires_in": 86400 * 30,
                        "refresh_token": new_refresh,
                        "scope": "mcp:tools",
                    })
                    return

                if grant != "authorization_code":
                    self._send_json(400, {"error": "unsupported_grant_type"})
                    return
                with LOCK:
                    rec = AUTH_CODES.pop(code, None)
                if not rec or rec["expires_at"] < time.time():
                    self._send_json(400, {"error": "invalid_grant", "error_description": "Code invalid or expired."})
                    return
                if rec.get("code_challenge"):
                    if not verifier or not hmac.compare_digest(_pkce_s256(verifier), rec["code_challenge"]):
                        self._send_json(400, {"error": "invalid_grant", "error_description": "PKCE verification failed."})
                        return
                access_tok = secrets.token_urlsafe(32)
                new_refresh = secrets.token_urlsafe(32)
                with LOCK:
                    app.tokens[access_tok] = {"created_at": time.time(), "client_id": rec["client_id"]}
                    app.refresh_tokens[new_refresh] = {"created_at": time.time(), "client_id": rec["client_id"]}
                    app.save_tokens()
                    app.save_refresh_tokens()
                self._send_json(200, {
                    "access_token": access_tok,
                    "token_type": "Bearer",
                    "expires_in": 86400 * 30,
                    "refresh_token": new_refresh,
                    "scope": "mcp:tools",
                })
                return

            if path == "/mcp":
                if not self._check_bearer():
                    hdr = {"WWW-Authenticate": f'Bearer resource_metadata="{app.public_url}/.well-known/oauth-protected-resource/mcp"'}
                    self._send_json(401, {"error": "unauthorized"}, hdr)
                    return
                try:
                    msg = json.loads(raw.decode("utf-8") or "{}")
                except Exception:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                    return
                method = msg.get("method")
                mid = msg.get("id")
                params = msg.get("params") or {}
                print(f"[{time.strftime('%H:%M:%S')}] MCP RPC -> {method} (id={mid})", flush=True)

                if method == "notifications/initialized":
                    self._send_bytes(202, b"", "application/json")
                    return
                if method == "initialize":
                    sid = self.headers.get("Mcp-Session-Id") or secrets.token_hex(16)
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "result": {
                                "protocolVersion": params.get("protocolVersion") or "2025-03-26",
                                "capabilities": {"tools": {"listChanged": False}},
                                "serverInfo": {"name": "termux-mcp", "version": VERSION},
                            },
                        },
                        extra_headers={"Mcp-Session-Id": sid},
                    )
                    return
                if method == "tools/list":
                    self._send_json(200, {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {"tools": app.workspace.tool_definitions()},
                    })
                    return
                if method == "tools/call":
                    tname = str(params.get("name") or "")
                    targs = params.get("arguments") or {}
                    try:
                        res = app.workspace.call_tool(tname, targs)
                        is_err = isinstance(res, dict) and "error" in res
                        self._send_json(200, {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "result": {
                                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                                "isError": is_err,
                            },
                        })
                    except Exception as exc:
                        self._send_json(200, {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "result": {
                                "content": [{"type": "text", "text": f"Error: {exc}"}],
                                "isError": True,
                            },
                        })
                    return
                if method == "ping":
                    self._send_json(200, {"jsonrpc": "2.0", "id": mid, "result": {}})
                    return
                self._send_json(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}})
                return

            self._send_json(404, {"error": "not_found"})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Pure-Python Termux MCP Server")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--public-url", type=str, default="")
    parser.add_argument("--folder", type=str, default=str(Path.home() / "termux-mcp" / "sandbox"))
    parser.add_argument("--allow-console", action="store_true")
    args = parser.parse_args()

    ws = McpWorkspace(Path(args.folder), allow_console=args.allow_console)
    app = AppState(args.public_url or f"http://127.0.0.1:{args.port}", args.port, ws)
    app.write_state()

    print(f"=== termux-mcp v{VERSION} · Arrow's Development Hub ===", flush=True)
    print(f"MCP Server URL : {app.public_url}/mcp", flush=True)
    print(f"Approval PIN   : {app.pin}", flush=True)
    print(f"OAuth ClientID : {app.default_client_id}", flush=True)
    print(f"Client Secret  : {app.default_client_secret}", flush=True)
    print(f"Safe Folder    : {ws.root}", flush=True)
    print(f"Console Tool   : {'ENABLED' if ws.allow_console else 'DISABLED'}", flush=True)

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _save_json(STATE_FILE, {"running": False})


if __name__ == "__main__":
    main()
