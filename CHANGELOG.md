# Changelog

All notable changes to `win-cua-guard` are documented in this file.

## [0.1.1] - 2026-12-05

### Added
- **Action Idempotency Guard (`ActionIdempotencyGuard`, `build_action_fingerprint`)**: Fail-closed cooldown deduplication preventing duplicate form submissions, double-clicked send buttons, or retried GUI mutations across in-memory or persistent atomic JSON state files (`--idempotency-key`, `--idempotency-window`, `--idempotency-state`).
- **Single-Attachment Send Guard (`SingleAttachmentGuard`, `assert_single_attachment_safe`)**: Fail-closed check asserting exact attachment counts, rejecting duplicate staged paths, and inspecting visible UI preview strings (e.g., `"Send 2 selected"`, `"3 attachments"`) before clicking Send.
- **Modal-Dialog Safety Policy (`ModalDialogPolicy`, `GuardPolicy.assert_modal_dialog_safe`)**: Blocks UAC/privilege prompts, destructive confirmation dialogs, and payment/broadcast confirmations by default, extensible via `blocked_modal_patterns` in YAML/JSON blocklists.
- **Preflight CLI & MCP Tool**: Added `win-cua preflight-send` and MCP tool `preflight_send_guard` plus optional idempotency parameters on `guarded_click`, `guarded_type_text`, and `guarded_hotkey`.
- **Cross-Platform Unit Tests**: Added Linux-runnable unit tests with mocked Win32/UIA surfaces covering idempotency, single-attachment guards, and modal-dialog policies.

### Fixed
- Query Win32 WindowStation/Desktop names in `get_desktop_environment()` via stdlib `ctypes` (`GetUserObjectInformationW`) instead of eagerly importing `pyautogui`/`pywin32`, allowing `--synthetic-selftest` and offline inspection to work in minimal Windows environments.

## [0.1.0] - 2026-11-16

### Added
- Initial public release with Per-Monitor v2 DPI awareness, 50/100px coordinate-grid overlay screenshots, `.NET` UI Automation lookup, Unicode `SendInput`, fail-closed blocklist policies, and FastMCP server.
