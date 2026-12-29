# termux-mcp

A lightweight, **zero-dependency Pure-Python MCP Server + OAuth 2.1 Bridge** built specifically for **Android Termux** — connecting **Gemini Web**, **Claude Web**, or **ChatGPT Connectors** to a scoped Safe Folder on your phone with **one command (`mcp`)**.

- **No Rust / No `pydantic` / No `pip install`** (100% Python standard library!)
- **Automated Alpine (~12 MB) + `ngrok`** permanent static HTTPS tunnel (bypasses Android 11+ `netlinkrib` errors without root!)
- **OAuth 2.1 + PKCE (S256) + Dynamic Client Registration + 6-digit Approval PIN**
- **PIN Brute-Force Protection:** 5 wrong PIN attempts cancel the request and trigger a 5-minute cooldown (`HTTP 429`)
- **Strict Token Security:** validated & rotated `refresh_token`, enforced PKCE verifier, and automatic 30-day token pruning
- **Enter-safe approval UI** (`Approve & Connect` is the default submit button)
- **Daily commands:** `mcp`, `mcp-stop`, `mcp-status`, `mcp-config`

## One-Time Setup (Termux)

> **Note:** Tested on **F-Droid / GitHub Releases** builds of Termux. Not tested on the Play Store build — F-Droid or GitHub is recommended.

```bash
pkg update -y && pkg install -y python git
git clone https://github.com/Arrows-Development-Hub/termux-mcp.git
cd termux-mcp
python setup.py
source ~/.bashrc
```

During setup, paste your free **ngrok Static Domain** and **Authtoken**, choose your **Safe Folder**, and pick whether `run_command` is allowed.

## Daily Usage

```bash
mcp         # Start Alpine ngrok + MCP server & print URL + 6-digit PIN
mcp-status  # Show running status, MCP URL, and current PIN
mcp-stop    # Stop both ngrok and MCP server cleanly
mcp-config  # Update folder, domain, authtoken, or console toggle
mcp-upgrade # Pull latest updates from GitHub and restart mcp
mcp-about   # Show version, author & repository info
mcp-help    # Show the full command manual & log paths
```

## Updating & Tips
- Run `mcp-upgrade` anytime to pull the latest version and restart automatically.
- When re-running `python setup.py` (or `mcp-config`), just press **Enter** on any prompt to keep your existing value (including your saved ngrok Authtoken).
- `run_command` defaults to **`N` (disabled)** for safety — enable it only when you need shell execution inside your Safe Folder.
- After changing `run_command` (or Safe Folder) via `mcp-config`, run `mcp` to restart, and **reconnect/refresh the MCP connector** in Gemini/Claude Web (if issues persist or tool permissions don't update, **disconnect/remove the connector from Connectors and connect it again**).
- If Android closes the tunnel while the screen is off, set **Settings → Apps → Termux → Battery → Unrestricted**.

## Security Warning
- Only pick a dedicated project/sandbox folder (never your full shared storage or folders containing secrets).
- Enabling `run_command` allows real shell execution inside that folder.
- Never share your MCP URL or 6-digit PIN, and run `mcp-stop` when done.

## License
MIT — see [LICENSE](LICENSE). Built by **Arrow's Development Hub**.
