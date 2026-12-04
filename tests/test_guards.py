"""Unit tests for win-cua-guard safety guardrails, blocklist loader, CLI, and MCP server."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from win_cua_guard import (  # noqa: E402
    ActionIdempotencyGuard,
    GuardPolicy,
    ModalDialogPolicy,
    SafetyBlockedError,
    SingleAttachmentGuard,
    assert_single_attachment_safe,
    build_action_fingerprint,
    cli,
    load_blocklist_config,
    mcp_server,
)


class TestGuardPolicy(unittest.TestCase):
    def test_baseline_blocks_chat_captcha_and_upload_dialog(self) -> None:
        gp = GuardPolicy()

        with self.assertRaises(SafetyBlockedError):
            gp.assert_window_info_safe(
                {"title": "WhatsApp Web", "exe": "msedge.exe", "class_name": "Chrome_WidgetWin_1"},
                "target_window",
            )
        with self.assertRaises(SafetyBlockedError):
            gp.assert_window_info_safe(
                {"title": "Chat", "exe": "WhatsApp.exe", "class_name": "ApplicationFrameWindow"},
                "target_window",
            )

        for title in ("Verify you are human", "Cloudflare Turnstile", "reCAPTCHA challenge"):
            with self.assertRaises(SafetyBlockedError):
                gp.assert_text_safe("target_window.title", title)

        with self.assertRaises(SafetyBlockedError):
            gp.assert_window_info_safe(
                {"title": "Choose File to Upload", "exe": "chrome.exe", "class_name": "#32770"},
                "foreground_window",
            )
        with self.assertRaises(SafetyBlockedError):
            gp.assert_window_info_safe(
                {"title": "Open", "exe": "acad.exe", "class_name": "#32770"},
                "foreground_window",
            )

        gp.assert_window_info_safe(
            {"title": "model.skp - SketchUp 2026", "exe": "SketchUp.exe", "class_name": "AfxFrameOrView140u"},
            "target_window",
        )

    def test_isolated_sandbox_desktop_blocked_and_default_allowed(self) -> None:
        gp = GuardPolicy()
        gp.assert_desktop_safe(
            {
                "window_station": "WinSta0",
                "desktop": "Default",
                "is_isolated_sandbox_desktop": False,
            }
        )
        with self.assertRaises(SafetyBlockedError):
            gp.assert_desktop_safe(
                {
                    "window_station": "WinSta0",
                    "desktop": "exebox-4821",
                    "is_isolated_sandbox_desktop": True,
                }
            )

    def test_load_example_yaml_blocklist_and_custom_rules(self) -> None:
        example_yaml = REPO_ROOT / "blocklist.example.yaml"
        self.assertTrue(example_yaml.is_file())
        gp = load_blocklist_config(example_yaml)

        with self.assertRaises(SafetyBlockedError):
            gp.assert_text_safe("focus.title", "Telegram Desktop")
        with self.assertRaises(SafetyBlockedError):
            gp.assert_text_safe("focus.title", "1Password Vault")
        with self.assertRaises(SafetyBlockedError):
            gp.assert_text_safe("focus.title", "WhatsApp")

    def test_cli_exit_code_2_on_safety_block_and_mcp_wrapper(self) -> None:
        example_yaml = REPO_ROOT / "blocklist.example.yaml"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["--blocklist", str(example_yaml), "focus", "--title", "Telegram"])
        self.assertEqual(rc, 2)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["blocked"])

        with mock.patch.object(
            cli,
            "get_desktop_environment",
            return_value={
                "window_station": "WinSta0",
                "desktop": "exebox-99",
                "is_isolated_sandbox_desktop": True,
            },
        ):
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc_sandbox = cli.main(["windows"])
            self.assertEqual(rc_sandbox, 2)
            self.assertTrue(json.loads(buf2.getvalue())["blocked"])

            out_json = json.loads(mcp_server.focus_window(title_pattern="WhatsApp"))
            self.assertFalse(out_json["ok"])
            self.assertTrue(out_json["blocked"])

    def test_synthetic_selftest_grid_and_parser(self) -> None:
        parsed = cli.build_parser().parse_args(["--blocklist", "custom.yaml", "click", "--x", "10", "--y", "20", "--dry-run"])
        self.assertEqual(parsed.cmd, "click")
        self.assertEqual(parsed.blocklist, "custom.yaml")
        self.assertTrue(parsed.dry_run)

        with tempfile.TemporaryDirectory() as tmp:
            out_png = Path(tmp) / "grid.png"
            try:
                import PIL  # noqa: F401
                has_pil = True
            except ImportError:
                has_pil = False

            if has_pil:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(["screenshot", "--synthetic-selftest", "--grid", "--out", str(out_png)])
                self.assertEqual(rc, 0)
                self.assertTrue(out_png.is_file())
                self.assertGreater(out_png.stat().st_size, 5000)
                data = json.loads(buf.getvalue())
                self.assertTrue(data["grid"])
                self.assertEqual(data["width"], 1280)
                self.assertEqual(data["height"], 720)
            else:
                class _FakeImg:
                    width = 1280
                    height = 720

                    def save(self, path, format=None):
                        Path(path).write_bytes(b"PNG_STUB_DATA")

                with (
                    mock.patch.object(cli, "get_desktop_environment", return_value={"window_station": "WinSta0", "desktop": "Default", "is_isolated_sandbox_desktop": False}),
                    mock.patch.object(cli, "build_synthetic_selftest_canvas", return_value=_FakeImg()),
                    mock.patch.object(cli, "draw_coordinate_grid", return_value=_FakeImg()) as mock_grid,
                ):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = cli.main(["screenshot", "--synthetic-selftest", "--grid", "--out", str(out_png)])
                    self.assertEqual(rc, 0)
                    self.assertTrue(mock_grid.called)
                    self.assertTrue(out_png.is_file())
                    self.assertEqual(json.loads(buf.getvalue())["width"], 1280)


class TestIdempotencyAttachmentAndModals(unittest.TestCase):
    def setUp(self) -> None:
        cli.reset_process_idempotency_guard()

    def test_action_idempotency_memory_and_persistent_state(self) -> None:
        fp1 = build_action_fingerprint("click", "SendButton", "proposal.pdf")
        fp2 = build_action_fingerprint("click", "SendButton", "proposal.pdf")
        self.assertEqual(fp1, fp2)

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "idem.json"
            g1 = ActionIdempotencyGuard(cooldown_seconds=15.0, state_file=state_path)
            receipt = g1.check_and_record(fp1, now_ts=1000.0)
            self.assertEqual(receipt.action_key, fp1)
            self.assertTrue(g1.is_duplicate(fp1, now_ts=1005.0))

            # Separate instance reading same persistent state must block duplicate
            g2 = ActionIdempotencyGuard(cooldown_seconds=15.0, state_file=state_path)
            with self.assertRaises(SafetyBlockedError):
                g2.check_and_record(fp1, now_ts=1010.0)

            # After cooldown expires, action is allowed again
            receipt_after = g2.check_and_record(fp1, now_ts=1020.0)
            self.assertEqual(receipt_after.recorded_at, 1020.0)

    def test_single_attachment_send_guard_blocks_misfires(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "floorplan.pdf"
            f2 = Path(tmp) / "elevation.pdf"
            f1.write_bytes(b"%PDF-1.4")
            f2.write_bytes(b"%PDF-1.4")

            ok_res = assert_single_attachment_safe(
                [str(f1)], preview_text="Send 1 selected", require_existing_files=True
            )
            self.assertTrue(ok_res["safe"])
            self.assertEqual(ok_res["preview_counts"], [1])

            # 0 attachments -> fail closed
            with self.assertRaises(SafetyBlockedError):
                assert_single_attachment_safe([])

            # 2 attachments -> fail closed
            with self.assertRaises(SafetyBlockedError):
                assert_single_attachment_safe([str(f1), str(f2)])

            # Duplicate paths even with expected_count=2 -> fail closed
            with self.assertRaises(SafetyBlockedError):
                SingleAttachmentGuard(expected_count=2).assert_safe([str(f1), str(f1)])

            # UI preview reports multiple staged attachments -> fail closed
            for bad_preview in ("Send 2 selected", "3 files attached", "Attach 4 files", "Attachments: 2"):
                with self.assertRaises(SafetyBlockedError):
                    assert_single_attachment_safe([str(f1)], preview_text=bad_preview)

            # Missing file when require_existing_files=True -> fail closed
            with self.assertRaises(SafetyBlockedError):
                assert_single_attachment_safe(
                    [str(Path(tmp) / "missing.pdf")], require_existing_files=True
                )

    def test_modal_dialog_safety_policy_and_yaml_extension(self) -> None:
        mp = ModalDialogPolicy()
        self.assertTrue(mp.evaluate_modal("Export Complete", "Saved to disk", ["OK"])["safe"])

        for title, body in (
            ("User Account Control", "Do you want to allow this app to make changes?"),
            ("Confirm Action", "Are you sure you want to permanently delete this folder?"),
            ("Checkout", "Click to confirm payment of $499"),
            ("Broadcast", "Send to all 500 workspace members?"),
        ):
            with self.assertRaises(SafetyBlockedError):
                mp.assert_modal_safe(title, body)

        example_yaml = REPO_ROOT / "blocklist.example.yaml"
        gp = load_blocklist_config(example_yaml)
        with self.assertRaises(SafetyBlockedError):
            gp.assert_modal_dialog_safe("Settings", "Revoke API key immediately?")

        # Benign modal passes
        gp.assert_modal_dialog_safe("Export Settings", "Choose PDF resolution", ["Export", "Cancel"])

    def test_cli_preflight_send_and_mocked_win32_guarded_click(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "idem_state.json"

            # First preflight-send passes
            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1):
                rc1 = cli.main(
                    [
                        "preflight-send",
                        "--attachment",
                        "report.pdf",
                        "--preview-text",
                        "1 file attached",
                        "--modal-title",
                        "Attach File",
                        "--idempotency-key",
                        "send-report-1",
                        "--idempotency-state",
                        str(state_file),
                    ]
                )
            self.assertEqual(rc1, 0)
            self.assertTrue(json.loads(buf1.getvalue())["ok"])

            # Immediate duplicate preflight-send fails closed with exit code 2
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli.main(
                    [
                        "preflight-send",
                        "--attachment",
                        "report.pdf",
                        "--idempotency-key",
                        "send-report-1",
                        "--idempotency-state",
                        str(state_file),
                    ]
                )
            self.assertEqual(rc2, 2)
            self.assertTrue(json.loads(buf2.getvalue())["blocked"])

            # Multi-attachment MCP preflight fails closed
            mcp_bad = json.loads(
                mcp_server.preflight_send_guard(
                    attachments=["a.pdf"],
                    preview_text="Send 2 selected",
                )
            )
            self.assertFalse(mcp_bad["ok"])
            self.assertTrue(mcp_bad["blocked"])

            # Mocked Win32/UIA click on Linux validates idempotency across repeated MCP calls
            fake_win32gui = mock.MagicMock()
            fake_win32gui.GetForegroundWindow.return_value = 1001
            fake_win32gui.IsWindow.return_value = True
            fake_win32gui.GetWindowText.return_value = "Editor - Untitled"
            fake_win32gui.GetClassName.return_value = "Chrome_WidgetWin_1"
            fake_win32gui.GetWindowRect.return_value = (0, 0, 1280, 720)
            fake_win32gui.IsIconic.return_value = False
            fake_win32gui.WindowFromPoint.return_value = 1001
            fake_win32gui.GetAncestor.return_value = 1001

            fake_win32process = mock.MagicMock()
            fake_win32process.GetWindowThreadProcessId.return_value = (1, 4242)
            fake_win32con = mock.MagicMock()
            fake_win32con.GA_ROOT = 2

            with (
                mock.patch.object(
                    cli,
                    "get_desktop_environment",
                    return_value={
                        "window_station": "WinSta0",
                        "desktop": "Default",
                        "is_isolated_sandbox_desktop": False,
                    },
                ),
                mock.patch.object(
                    cli,
                    "_win32",
                    return_value=(
                        mock.MagicMock(),
                        mock.MagicMock(),
                        fake_win32con,
                        fake_win32gui,
                        fake_win32process,
                        mock.MagicMock(),
                    ),
                ),
                mock.patch.object(cli, "_get_process_name", return_value="Code.exe"),
            ):
                first = json.loads(
                    mcp_server.guarded_click(
                        x=300, y=200, dry_run=True, idempotency_key="click-submit-77"
                    )
                )
                self.assertTrue(first["ok"])
                self.assertTrue(first["dry_run"])

                second = json.loads(
                    mcp_server.guarded_click(
                        x=300, y=200, dry_run=True, idempotency_key="click-submit-77"
                    )
                )
                self.assertFalse(second["ok"])
                self.assertTrue(second["blocked"])


if __name__ == "__main__":
    unittest.main()
