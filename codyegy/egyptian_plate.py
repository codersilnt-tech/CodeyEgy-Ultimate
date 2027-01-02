"""Egyptian vehicle plate input validation.

This module validates and normalizes a plate string only. It does not query
non-public registries, identify owners, or infer vehicle/owner records.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

_ARABIC_TO_WESTERN = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_ALLOWED_ARABIC = set("ابتثجحخدذرزسشصضطظعغفقكلمنهويأإآىة")
_ALLOWED_LATIN = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SEPARATORS = re.compile(r"[\s\-_.]+")


def normalize_plate(value: str) -> str:
    """Normalize whitespace and Arabic/Persian digits while preserving letters."""
    if not isinstance(value, str):
        raise TypeError("Plate must be supplied as text.")
    normalized = unicodedata.normalize("NFKC", value).translate(_ARABIC_TO_WESTERN)
    normalized = _SEPARATORS.sub("", normalized).upper()
    if not normalized or len(normalized) > 16:
        raise ValueError("Enter a non-empty Egyptian plate number (maximum 16 characters).")
    return normalized


def validate_egyptian_plate(value: str) -> dict[str, Any]:
    """Validate common standard plate structure without claiming registry validity."""
    normalized = normalize_plate(value)
    digits = "".join(ch for ch in normalized if ch.isdigit())
    letters = "".join(ch for ch in normalized if ch.isalpha())
    unsupported = [ch for ch in normalized
                   if not (ch.isdigit() or ch in _ALLOWED_ARABIC or ch in _ALLOWED_LATIN)]
    if unsupported:
        return {
            "module": "egyptian_plate_validation", "valid_format": False,
            "normalized_input": normalized, "status": "invalid_characters",
            "unsupported_characters": sorted(set(unsupported)),
            "lookup_status": "not_performed",
            "note": "Only format validation is available; no vehicle registry was queried.",
        }
    # Common standard series: Cairo 3 digits + 3 letters; Giza 4 digits + 2 letters;
    # most other governorates 4 digits + 3 letters. This is not exhaustive.
    common = {(3, 3): "common_cairo_shape", (4, 2): "common_giza_shape",
              (4, 3): "common_other_governorates_shape"}
    shape = (len(digits), len(letters))
    valid = shape in common and len(digits) + len(letters) == len(normalized)
    return {
        "module": "egyptian_plate_validation",
        "valid_format": valid,
        "normalized_input": normalized,
        "digit_count": len(digits),
        "letter_count": len(letters),
        "format_class": common.get(shape) if valid else None,
        "status": "format_only_valid" if valid else "format_not_recognized",
        "lookup_status": "not_configured",
        "note": (
            "The format resembles a commonly documented Egyptian standard plate shape. "
            "This does not verify registration, ownership, validity, or vehicle details."
            if valid else
            "The input does not match the common standard plate shapes supported here. "
            "Special, temporary, diplomatic, police, motorcycle, and legacy formats may differ."
        ),
        "privacy": "No owner identity or personal data is accessed or returned.",
    }
