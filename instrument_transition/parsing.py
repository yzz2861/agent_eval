"""Exact-precision parsing for legacy instrument text columns.

Older instrument firmware concatenated the dimension into the text column
(for example ``"23.45 V"``).  New firmware emits an exact ``Decimal`` value
and a separate unit column.

Every numeric conversion here goes through :class:`decimal.Decimal` built
directly from the matched substring -- ``float`` is never involved, so a
legacy value such as ``"0.12345678901234567890123456789 V"`` keeps all of
its significant digits.

The canonical key (:func:`canonical_decimal_key`) is scale-insensitive
(``Decimal('1.20')`` and ``Decimal('1.2')`` share a key) and is used both by
the custom field's equality expression and by the SQLite UDFs / expression
indexes, so SQL equality matches Python ``Decimal`` equality semantics.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Optional

# Names of the SQLite user-defined functions shared by the field expression,
# the migration indexes and the verification query plans.
CANON_DECIMAL_UDF = "pw_inst_canon_decimal"
LEGACY_VALUE_UDF = "pw_inst_legacy_value"
LEGACY_UNIT_UDF = "pw_inst_legacy_unit"

_NUMBER_PATTERN = r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
_LEADING_NUMBER_RE = re.compile(r"^\s*(?P<number>" + _NUMBER_PATTERN + r")")

# Characters that may not directly follow a consumed number: they indicate a
# malformed numeric token (e.g. ``12.34.56`` or ``12e3e4``).
_BAD_BOUNDARY_CHARS = frozenset("0123456789.eE+-" )


def coerce_decimal(value: Any) -> Decimal:
    """Coerce a Decimal/str/int to :class:`Decimal` without float rounding."""
    if isinstance(value, Decimal):
        return value
    if isinstance(value, float):
        # ``str(float)`` yields the shortest decimal that round-trips, which
        # is the value the caller actually meant; high-precision callers pass
        # ``Decimal`` or ``str`` instead.
        return Decimal(str(value))
    return Decimal(str(value))


def canonical_decimal_key(value: Any) -> str:
    """Return the fixed-point, scale-normalized equality key for ``value``.

    Raises ``ValueError`` for non-finite values (NaN/Infinity) which are not
    valid instrument readings.
    """
    decimal_value = coerce_decimal(value)
    if not decimal_value.is_finite():
        raise ValueError("non-finite decimal value: %r" % (value,))
    if decimal_value == 0:
        return "0"
    # Build the canonical fixed-point key straight from the Decimal tuple.
    # This avoids Decimal.normalize() rounding to the default context
    # precision (28 digits) while still removing scale-only trailing zeros,
    # so numerically equal values with different scales share one key and
    # high-precision readings keep every digit.
    sign, digits, exponent = decimal_value.as_tuple()
    digit_text = "".join(str(digit) for digit in digits)
    while len(digit_text) > 1 and digit_text.endswith("0"):
        digit_text = digit_text[:-1]
        exponent += 1
    if exponent >= 0:
        fixed = digit_text + ("0" * exponent)
    elif -exponent >= len(digit_text):
        fixed = "0." + ("0" * (-exponent - len(digit_text))) + digit_text
    else:
        split = len(digit_text) + exponent
        fixed = digit_text[:split] + "." + digit_text[split:]
    return ("-" + fixed) if sign else fixed


def exact_decimal_text(value: Any) -> str:
    """Return the exact textual representation used for TEXT storage.

    Unlike :func:`canonical_decimal_key`, the original scale is preserved
    (``Decimal('0.5000')`` stays ``'0.5000'``), so the source precision is
    retained verbatim in the new structured column.
    """
    return str(coerce_decimal(value))


def normalize_unit(unit: Optional[str]) -> Optional[str]:
    """Trim and Unicode-NFC-normalize a unit token for comparison."""
    if unit is None:
        return None
    if not isinstance(unit, str):
        unit = str(unit)
    normalized = unicodedata.normalize("NFC", unit.strip())
    return normalized or None


@dataclass(frozen=True)
class LegacyParse:
    """Result of interpreting one legacy text cell."""

    raw: str
    ok: bool
    value: Optional[Decimal] = None
    unit: Optional[str] = None
    reason: Optional[str] = None

    @property
    def canonical(self) -> Optional[str]:
        if not self.ok or self.value is None:
            return None
        return canonical_decimal_key(self.value)


def parse_legacy_reading(text: Any) -> LegacyParse:
    """Parse a legacy ``"<number> <unit>"`` text value exactly.

    Returns a :class:`LegacyParse` with ``ok=False`` and a human-readable
    ``reason`` for every illegal value; callers list those rows instead of
    dropping or crashing on them.
    """
    if not isinstance(text, str):
        return LegacyParse(raw=repr(text), ok=False,
                           reason="legacy cell is not text")
    if not text.strip():
        return LegacyParse(raw=text, ok=False, reason="empty legacy text")

    match = _LEADING_NUMBER_RE.match(text)
    if match is None:
        return LegacyParse(raw=text, ok=False,
                           reason="no decimal number prefix")

    number_text = match.group("number")
    try:
        value = Decimal(number_text)
    except InvalidOperation:
        return LegacyParse(raw=text, ok=False,
                           reason="number is not a valid Decimal")
    if not value.is_finite():
        return LegacyParse(raw=text, ok=False,
                           reason="non-finite decimal value")

    remainder = text[match.end():].strip()
    if remainder and remainder[0] in _BAD_BOUNDARY_CHARS:
        return LegacyParse(raw=text, ok=False,
                           reason="malformed number/unit boundary")

    return LegacyParse(raw=text, ok=True, value=value,
                       unit=normalize_unit(remainder))


# ---------------------------------------------------------------------------
# SQLite UDF adapters.  These are registered on every Peewee SQLite
# connection via :func:`instrument_transition.fields.install_reading_udfs`
# and are deterministic so they may back expression indexes.
# ---------------------------------------------------------------------------

def udf_canon_decimal(value: Any) -> Optional[str]:
    if value is None:
        return None
    try:
        return canonical_decimal_key(value)
    except (ValueError, InvalidOperation):
        return None


def udf_legacy_value(text: Any) -> Optional[str]:
    parsed = parse_legacy_reading(text)
    return parsed.canonical if parsed.ok else None


def udf_legacy_unit(text: Any) -> Optional[str]:
    parsed = parse_legacy_reading(text)
    return parsed.unit if parsed.ok else None
