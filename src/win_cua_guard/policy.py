"""Fail-closed safety guardrails, modal-dialog policy, and YAML/JSON blocklist loader."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BASELINE_BLOCKED_PATTERNS: tuple[str, ...] = (
    r"(?i)(whatsapp)",
    r"(?i)(recaptcha|turnstile|captcha|cf-turnstile|verify\s+you\s+are\s+human)",
    r"(?i)(antigravity.*automation|agent.*permission)",
)

BASELINE_UPLOAD_DIALOG_PATTERN = (
    r"(?i)^(open|file upload|choose file( to upload)?|select file|打开|选择要上[传载]的文件)$"
)

BASELINE_MODAL_DIALOG_PATTERNS: tuple[str, ...] = (
    r"(?i)(user\s+account\s+control|windows\s+security|credential\s+manager|run\s+as\s+administrator)",
    r"(?i)(permanently\s+delete|delete\s+permanently|empty\s+recycle\s+bin|format\s+(?:drive|disk)|factory\s+reset)",
    r"(?i)(confirm\s+payment|authorize\s+(?:payment|transfer)|wire\s+transfer|place\s+order|send\s+to\s+all)",
)


class SafetyBlockedError(RuntimeError):
    """Raised when an operation targets a guarded or sandbox-isolated surface."""


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal YAML subset parser for blocklist files when PyYAML is not installed."""
    result: dict[str, Any] = {}
    current_key: str | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_key is not None:
            val = stripped[2:].strip()
            if (val.startswith('"') and val.endswith('"')) or (
                val.startswith("'") and val.endswith("'")
            ):
                val = val[1:-1]
            if not isinstance(result.get(current_key), list):
                result[current_key] = []
            result[current_key].append(val)
            continue
        if ":" in stripped:
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip()
            if "#" in val and not (val.startswith('"') or val.startswith("'")):
                val = val.split("#", 1)[0].strip()
            if not val:
                result[key] = []
                current_key = key
            else:
                current_key = None
                if val.lower() == "true":
                    result[key] = True
                elif val.lower() == "false":
                    result[key] = False
                elif (val.startswith('"') and val.endswith('"')) or (
                    val.startswith("'") and val.endswith("'")
                ):
                    result[key] = val[1:-1]
                else:
                    result[key] = val
    return result


def _load_structured_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        try:
            import yaml  # type: ignore

            data = yaml.safe_load(text) or {}
        except ImportError:
            data = _parse_simple_yaml(text)
    if not isinstance(data, dict):
        raise ValueError(f"Blocklist config must be a mapping/dict: {path}")
    return data


@dataclass(slots=True)
class ModalDialogPolicy:
    """Fail-closed policy blocking destructive, privilege, and financial confirmation modals."""

    extra_modal_patterns: list[str] = field(default_factory=list)
    _compiled_modal_patterns: list[re.Pattern[str]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        combined = list(BASELINE_MODAL_DIALOG_PATTERNS) + [
            p for p in self.extra_modal_patterns if p and p not in BASELINE_MODAL_DIALOG_PATTERNS
        ]
        self._compiled_modal_patterns = [re.compile(p) for p in combined]

    def evaluate_modal(
        self,
        title: str,
        body_text: str = "",
        buttons: list[str] | None = None,
    ) -> dict[str, Any]:
        """Classify a modal dialog without raising; returns {'safe': bool, 'matched': ...}."""
        parts = [title or "", body_text or "", " ".join(buttons or [])]
        surface = " | ".join(p.strip() for p in parts if p and p.strip())
        for rx in self._compiled_modal_patterns:
            match = rx.search(surface)
            if match:
                return {
                    "safe": False,
                    "matched_text": match.group(0),
                    "pattern": rx.pattern,
                }
        return {"safe": True, "matched_text": None, "pattern": None}

    def assert_modal_safe(
        self,
        title: str,
        body_text: str = "",
        buttons: list[str] | None = None,
        context: str = "modal_dialog",
    ) -> None:
        """Fail closed if modal dialog title, body text, or button labels match a risky pattern."""
        verdict = self.evaluate_modal(title=title, body_text=body_text, buttons=buttons)
        if not verdict["safe"]:
            raise SafetyBlockedError(
                f"Blocked by modal safety policy ({context} matched {verdict['matched_text']!r}): "
                f"title={title!r}"
            )


@dataclass(slots=True)
class GuardPolicy:
    """Fail-closed policy checking text targets, HWNDs, upload/modal dialogs, and Win32 desktops."""

    extra_patterns: list[str] = field(default_factory=list)
    extra_modal_patterns: list[str] = field(default_factory=list)
    upload_dialog_pattern: str = BASELINE_UPLOAD_DIALOG_PATTERN
    require_default_desktop: bool = True
    _compiled_patterns: list[re.Pattern[str]] = field(init=False, repr=False)
    _upload_rx: re.Pattern[str] = field(init=False, repr=False)
    _modal_policy: ModalDialogPolicy = field(init=False, repr=False)

    def __post_init__(self) -> None:
        all_patterns = list(BASELINE_BLOCKED_PATTERNS) + [
            p for p in self.extra_patterns if p and p not in BASELINE_BLOCKED_PATTERNS
        ]
        self._compiled_patterns = [re.compile(p) for p in all_patterns]
        self._upload_rx = re.compile(self.upload_dialog_pattern)
        self._modal_policy = ModalDialogPolicy(extra_modal_patterns=list(self.extra_modal_patterns))

    def assert_text_safe(self, label: str, value: str | None) -> None:
        """Fail closed if string matches any baseline or user-configured block pattern."""
        if not value:
            return
        for rx in self._compiled_patterns:
            if rx.search(value):
                raise SafetyBlockedError(
                    f"Blocked by safety policy ({label} matched guard pattern): {value!r}"
                )

    def assert_modal_dialog_safe(
        self,
        title: str,
        body_text: str = "",
        buttons: list[str] | None = None,
        context: str = "modal_dialog",
    ) -> None:
        """Fail closed if a modal/confirmation dialog is destructive, privileged, or financial."""
        self.assert_text_safe(f"{context}.title", title)
        self.assert_text_safe(f"{context}.body", body_text)
        self._modal_policy.assert_modal_safe(
            title=title,
            body_text=body_text,
            buttons=buttons,
            context=context,
        )

    def assert_desktop_safe(self, desktop_env: dict[str, Any]) -> None:
        """Fail closed when invoked inside an isolated non-Default Win32 desktop."""
        if not self.require_default_desktop:
            return
        desktop = str(desktop_env.get("desktop", "unknown"))
        winsta = str(desktop_env.get("window_station", "unknown"))
        isolated = bool(desktop_env.get("is_isolated_sandbox_desktop")) or (
            desktop.lower() != "default"
        )
        if isolated:
            raise SafetyBlockedError(
                "Blocked by Win32 desktop isolation: current process runs on "
                f"{winsta}\\{desktop} rather than WinSta0\\Default. "
                "Use headless automation or an interactive WinSta0\\Default terminal."
            )

    def assert_window_info_safe(self, info: dict[str, Any], context: str) -> None:
        """Fail closed if window title, executable, #32770 upload, or risky modal is guarded."""
        title = str(info.get("title") or "")
        exe = str(info.get("exe") or "")
        class_name = str(info.get("class_name") or "")
        body_text = str(info.get("body_text") or "")
        self.assert_text_safe(f"{context}.title", title)
        self.assert_text_safe(f"{context}.exe", exe)
        if class_name == "#32770" and self._upload_rx.match(title.strip()):
            raise SafetyBlockedError(
                f"Blocked by safety policy ({context} is an OS file chooser dialog): {title!r}"
            )
        self._modal_policy.assert_modal_safe(title=title, body_text=body_text, context=context)


def load_blocklist_config(path: str | Path | None = None) -> GuardPolicy:
    """Load GuardPolicy from --blocklist path, WIN_CUA_BLOCKLIST env var, or defaults."""
    resolved: Path | None = None
    if path is not None:
        resolved = Path(path)
        if not resolved.is_file():
            raise FileNotFoundError(f"Blocklist file not found: {resolved}")
    else:
        env_path = os.environ.get("WIN_CUA_BLOCKLIST", "").strip()
        if env_path:
            cand = Path(os.path.expanduser(env_path))
            if not cand.is_file():
                raise FileNotFoundError(f"WIN_CUA_BLOCKLIST file not found: {cand}")
            resolved = cand

    if resolved is None:
        return GuardPolicy()

    raw = _load_structured_file(resolved)
    extra = [str(p) for p in raw.get("blocked_patterns", []) if str(p).strip()]
    extra_modals = [str(p) for p in raw.get("blocked_modal_patterns", []) if str(p).strip()]
    upload_pat = str(raw.get("upload_dialog_pattern") or BASELINE_UPLOAD_DIALOG_PATTERN)
    req_default = bool(raw.get("require_default_desktop", True))
    return GuardPolicy(
        extra_patterns=extra,
        extra_modal_patterns=extra_modals,
        upload_dialog_pattern=upload_pat,
        require_default_desktop=req_default,
    )
