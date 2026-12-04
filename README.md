# win-cua-guard

A Per-Monitor v2 DPI-aware Windows Computer Use (CUA) CLI and FastMCP server with **fail-closed safety guardrails** — built to sit underneath local desktop agents such as **Grok Bot**, **OpenAI Codex**, **Claude Computer Use**, and custom MCP CUA clients.

## Why?

Raw GUI automation agents routinely misclick across scaled multi-monitor setups, break inside isolated Windows sandbox desktops (`WinSta0\exebox-*`), double-submit forms on upload retries, accidentally ship multiple staged attachments (`"Send 2 selected"`), or click through destructive/UAC modal dialogs.

`win-cua-guard` provides a deterministic, fail-closed safety layer:
- **Per-Monitor v2 DPI Awareness** initialized *before* importing PyAutoGUI.
- **50px / 100px Coordinate-Grid Overlay Screenshots** (`--grid`) + offline `--synthetic-selftest` calibration canvas.
- **.NET UI Automation Lookup** (`uia-find`) returning exact element bounding rectangles and center coordinates.
- **Unicode-safe Win32 `SendInput`** (`KEYEVENTF_UNICODE`) without clipboard clobbering.
- **Action-Idempotency & Single-Attachment Send Guards (`v0.1.1`)**: Deduplicates repeated submit/send actions within a configurable cooldown window and blocks multi-attachment or preview-counter mismatches before clicking Send.
- **Modal-Dialog & Baseline Fail-Closed Guardrails** (`SafetyBlockedError`, exit code `2`) enforced across both CLI and MCP tools, extensible via `--blocklist` YAML/JSON policies.

## Baseline & Custom Guardrails

Baseline protections (always fail-closed):
- Messaging / chat surfaces (`WhatsApp`)
- Anti-bot / CAPTCHA gates (`reCAPTCHA`, `Turnstile`, `cf-turnstile`, `captcha`)
- `#32770` OS file chooser / upload dialogs (`Open`, `File Upload`, `Choose File to Upload`, `Select File`)
- Risky modal confirmation dialogs (`User Account Control`, `Windows Security`, `permanently delete`, `confirm payment`, `send to all`)
- Non-Default Win32 sandbox desktops (`WinSta0\exebox-*`)

Extend with `--blocklist blocklist.example.yaml` (or `WIN_CUA_BLOCKLIST` env var), including custom `blocked_patterns` and `blocked_modal_patterns`.

## Quickstart

```bash
pip install -e .

# Inspect monitors, DPI awareness mode, and Win32 desktop station
win-cua screen-info

# Capture a coordinate-grid screenshot of a target window
win-cua screenshot --title "SketchUp" --grid --out screen_grid.png

# Generate an offline synthetic calibration grid (works inside sandboxes)
win-cua screenshot --synthetic-selftest --grid --out selftest.png

# Run a fail-closed preflight send check (single attachment + modal + idempotency)
win-cua preflight-send \
  --attachment ./proposal.pdf \
  --preview-text "1 file attached" \
  --idempotency-key "send-proposal-2026-12-05" \
  --idempotency-state ./.cua_idempotency.json

# Apply custom blocklist rules & action idempotency on click
win-cua --blocklist blocklist.example.yaml click --x 400 --y 300 \
  --idempotency-key "submit-form-42" --dry-run
```

### MCP Server Configuration (Grok Bot / Codex / Claude Computer Use)

```json
{
  "mcpServers": {
    "win-cua-guard": {
      "command": "win-cua-mcp",
      "args": ["--blocklist", "C:\\path\\to\\blocklist.example.yaml"]
    }
  }
}
```

MCP tools exposed: `screen_info`, `list_windows`, `screenshot_with_grid`, `uia_find`, `focus_window`, `preflight_send_guard`, `guarded_click`, `guarded_type_text`, and `guarded_hotkey`.

## Running Tests

Core safety policies, idempotency guards, attachment checks, CLI parsing, and mocked Win32/MCP wrappers run cleanly on Linux, macOS, and Windows:

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
