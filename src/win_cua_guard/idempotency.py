"""Action-idempotency and single-attachment send guardrails for desktop computer-use agents."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .policy import SafetyBlockedError

_PREVIEW_COUNT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)\b(?:send|attach|upload|remove|staged)\s+(\d+)\s+"
        r"(?:selected|files?|items?|attachments?|photos?|images?|documents?)\b"
    ),
    re.compile(
        r"(?i)\b(\d+)\s+(?:selected|files?\s+attached|files?\s+selected|items?\s+selected|"
        r"attachments?|files?|items?)\b"
    ),
    re.compile(r"(?i)\b(?:attachments?|selected)\s*[:(\[]\s*(\d+)\s*[\])]?"),
)


def build_action_fingerprint(action_type: str, target: str, payload: str = "") -> str:
    """Create a deterministic SHA-256 idempotency fingerprint for a desktop action."""
    canonical = json.dumps(
        {
            "action_type": action_type.strip().lower(),
            "target": target.strip(),
            "payload": payload,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


@dataclass(slots=True)
class IdempotencyReceipt:
    """Receipt returned when an idempotent action is recorded for the first time."""

    action_key: str
    recorded_at: float
    expires_at: float
    cooldown_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_key": self.action_key,
            "recorded_at": round(self.recorded_at, 3),
            "expires_at": round(self.expires_at, 3),
            "cooldown_seconds": self.cooldown_seconds,
        }


class ActionIdempotencyGuard:
    """Fail-closed deduplication guard preventing duplicate desktop submits or double-clicks."""

    def __init__(
        self,
        *,
        cooldown_seconds: float = 15.0,
        state_file: str | Path | None = None,
    ) -> None:
        if cooldown_seconds <= 0:
            raise ValueError("cooldown_seconds must be positive")
        self.cooldown_seconds = float(cooldown_seconds)
        self.state_file = Path(state_file) if state_file else None
        self._records: dict[str, dict[str, Any]] = {}
        if self.state_file is not None:
            self._records = self._load_state()

    def _load_state(self) -> dict[str, dict[str, Any]]:
        if self.state_file is None or not self.state_file.is_file():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("entries"), dict):
                return dict(data["entries"])
        except Exception:
            pass
        return {}

    def _persist_state(self) -> None:
        if self.state_file is None:
            return
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = Path(f"{self.state_file}.tmp.{os.getpid()}")
        try:
            tmp_path.write_text(
                json.dumps({"version": 1, "entries": self._records}, indent=2) + "\n",
                encoding="utf-8",
            )
            os.replace(tmp_path, self.state_file)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    def prune_expired(self, *, now_ts: float | None = None) -> int:
        """Remove entries whose cooldown window has elapsed."""
        ts = now_ts if now_ts is not None else time.time()
        expired = [k for k, v in self._records.items() if float(v.get("expires_at", 0.0)) <= ts]
        for key in expired:
            self._records.pop(key, None)
        if expired and self.state_file is not None:
            self._persist_state()
        return len(expired)

    def is_duplicate(self, action_key: str, *, now_ts: float | None = None) -> bool:
        """Return True if action_key is still inside its active deduplication window."""
        if self.state_file is not None:
            self._records = self._load_state()
        ts = now_ts if now_ts is not None else time.time()
        entry = self._records.get(action_key)
        if not entry:
            return False
        return float(entry.get("expires_at", 0.0)) > ts

    def check_and_record(
        self,
        action_key: str,
        *,
        now_ts: float | None = None,
        cooldown_seconds: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> IdempotencyReceipt:
        """Record action_key or fail closed with SafetyBlockedError on duplicate invocation."""
        key = action_key.strip()
        if not key:
            raise ValueError("action_key must be non-empty")
        eff_cooldown = (
            float(cooldown_seconds) if cooldown_seconds is not None else self.cooldown_seconds
        )
        if eff_cooldown <= 0:
            raise ValueError("cooldown_seconds must be positive")
        if self.state_file is not None:
            self._records = self._load_state()

        ts = now_ts if now_ts is not None else time.time()
        self.prune_expired(now_ts=ts)

        existing = self._records.get(key)
        if existing and float(existing.get("expires_at", 0.0)) > ts:
            remaining = round(float(existing["expires_at"]) - ts, 2)
            raise SafetyBlockedError(
                f"Blocked by action idempotency guard: duplicate action_key={key!r} "
                f"within cooldown ({remaining}s remaining)."
            )

        expires_at = ts + eff_cooldown
        self._records[key] = {
            "recorded_at": ts,
            "expires_at": expires_at,
            "metadata": metadata or {},
        }
        self._persist_state()
        return IdempotencyReceipt(
            action_key=key,
            recorded_at=ts,
            expires_at=expires_at,
            cooldown_seconds=eff_cooldown,
        )


def detect_preview_attachment_counts(preview_text: str) -> list[int]:
    """Extract numeric attachment/selection counts reported in a UI preview banner."""
    if not preview_text:
        return []
    counts: list[int] = []
    seen_spans: set[tuple[int, int]] = set()
    for rx in _PREVIEW_COUNT_PATTERNS:
        for match in rx.finditer(preview_text):
            span = match.span(1)
            if span in seen_spans:
                continue
            try:
                counts.append(int(match.group(1)))
                seen_spans.add(span)
            except (IndexError, ValueError):
                continue
    return counts


class SingleAttachmentGuard:
    """Fail-closed send validator preventing multi-attachment or duplicate-file misfires."""

    def __init__(self, *, expected_count: int = 1, require_existing_files: bool = False) -> None:
        if expected_count < 1:
            raise ValueError("expected_count must be >= 1")
        self.expected_count = int(expected_count)
        self.require_existing_files = bool(require_existing_files)

    def assert_safe(
        self,
        attachments: Sequence[str | Path],
        *,
        preview_text: str = "",
    ) -> dict[str, Any]:
        """Validate attachment list and UI preview text before clicking Send."""
        cleaned = [str(a).strip() for a in attachments if str(a).strip()]
        if len(cleaned) != self.expected_count:
            raise SafetyBlockedError(
                f"Blocked by single-attachment send guard: expected exactly {self.expected_count} "
                f"attachment(s), got {len(cleaned)}."
            )

        normalized_seen: set[str] = set()
        for raw_path in cleaned:
            norm = os.path.normcase(os.path.normpath(raw_path)).replace("\\", "/")
            if norm in normalized_seen:
                raise SafetyBlockedError(
                    f"Blocked by single-attachment send guard: duplicate staged attachment {raw_path!r}."
                )
            normalized_seen.add(norm)
            if self.require_existing_files and not Path(raw_path).is_file():
                raise SafetyBlockedError(
                    f"Blocked by single-attachment send guard: attachment does not exist: {raw_path!r}."
                )

        preview_counts = detect_preview_attachment_counts(preview_text)
        mismatched = [c for c in preview_counts if c != self.expected_count]
        if mismatched:
            raise SafetyBlockedError(
                f"Blocked by single-attachment send guard: UI preview indicates {mismatched} "
                f"staged item(s) instead of {self.expected_count} (preview={preview_text!r})."
            )

        return {
            "safe": True,
            "expected_count": self.expected_count,
            "attachments": cleaned,
            "preview_counts": preview_counts,
        }


def assert_single_attachment_safe(
    attachments: Sequence[str | Path],
    *,
    preview_text: str = "",
    expected_count: int = 1,
    require_existing_files: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper validating single-attachment send invariants."""
    return SingleAttachmentGuard(
        expected_count=expected_count,
        require_existing_files=require_existing_files,
    ).assert_safe(attachments, preview_text=preview_text)
