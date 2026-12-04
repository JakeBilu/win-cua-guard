"""win-cua-guard: DPI-aware Windows Computer Use CLI & MCP server with fail-closed safety rails."""

from .idempotency import (
    ActionIdempotencyGuard,
    IdempotencyReceipt,
    SingleAttachmentGuard,
    assert_single_attachment_safe,
    build_action_fingerprint,
    detect_preview_attachment_counts,
)
from .policy import (
    BASELINE_BLOCKED_PATTERNS,
    BASELINE_MODAL_DIALOG_PATTERNS,
    GuardPolicy,
    ModalDialogPolicy,
    SafetyBlockedError,
    load_blocklist_config,
)

__all__ = [
    "ActionIdempotencyGuard",
    "BASELINE_BLOCKED_PATTERNS",
    "BASELINE_MODAL_DIALOG_PATTERNS",
    "GuardPolicy",
    "IdempotencyReceipt",
    "ModalDialogPolicy",
    "SafetyBlockedError",
    "SingleAttachmentGuard",
    "assert_single_attachment_safe",
    "build_action_fingerprint",
    "detect_preview_attachment_counts",
    "load_blocklist_config",
]
__version__ = "0.1.1"
