"""Public package surface for the export watermark library."""

from .embed import (
    check_integrity,
    embed,
    encode,
    export_batch,
    extract,
    new_watermark,
    validate_policy,
    verify,
)

__all__ = [
    "new_watermark",
    "encode",
    "embed",
    "extract",
    "verify",
    "check_integrity",
    "validate_policy",
    "export_batch",
]