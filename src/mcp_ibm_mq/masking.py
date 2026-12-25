"""Mask personal data before the model sees it.

Whatever an agent reads goes into a model's context, and from there into
prompts, logs, traces and sometimes a vendor's data store. Most agent tasks
("is order A-1001 shipped?", "why is this claim pended?") do not need the card
number or the Social Security number in the message, so with
``MQ_MASKING=on`` the server masks them on the way out:

* payment card numbers (13 to 19 digits that pass the Luhn check, with or
  without spaces and dashes): all but the last four digits;
* US Social Security numbers (``123-45-6789``): all but the last four;
* IBANs that pass the mod-97 check: all but the last four characters;
* email addresses: the local part;
* values of JSON fields named in ``MQ_MASK_FIELDS`` (for example
  ``memberSsn,dateOfBirth,accountNumber``), at any depth.

Numbers that fail the checksum (order numbers, tracking numbers) are left
alone. Digits written in other Unicode forms (for example full-width) are
caught too.

An agent sees unmasked data only when it has the ``mq.unmask`` scope and,
when entitlements are on, the user it acts for has it as well. The audit log
records how many values of each kind were masked, never the values.
"""

from __future__ import annotations

import json
import re
from typing import Any

OFF, ON = "off", "on"

_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")


def mode_from(value: str | None) -> str:
    value = (value or OFF).strip().lower()
    if value not in (OFF, ON):
        raise ValueError("MQ_MASKING must be 'off' or 'on'")
    return value


def fields_from(value: str | None) -> frozenset[str]:
    return frozenset(f.strip().lower() for f in (value or "").split(",") if f.strip())


def _digits(text: str) -> list[int]:
    return [int(ch) for ch in text if ch.isdigit()]


def luhn_ok(text: str) -> bool:
    digits = _digits(text)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(text: str) -> bool:
    s = text.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    try:
        number = int("".join(str(int(c, 36)) for c in moved))
    except ValueError:
        return False
    return number % 97 == 1


def _keep_last4(raw: str) -> str:
    chars = [c for c in raw if c.isalnum()]
    return "*" * (len(chars) - 4) + "".join(str(int(c)) if c.isdigit() else c for c in chars[-4:])


def mask_text(text: str, counts: dict[str, int]) -> str:
    def card(m: re.Match[str]) -> str:
        if not luhn_ok(m.group(0)):
            return m.group(0)
        counts["card"] = counts.get("card", 0) + 1
        return _keep_last4(m.group(0))

    def ssn(m: re.Match[str]) -> str:
        counts["ssn"] = counts.get("ssn", 0) + 1
        return "***-**-" + "".join(str(d) for d in _digits(m.group(0))[-4:])

    def iban(m: re.Match[str]) -> str:
        if not iban_ok(m.group(0)):
            return m.group(0)
        counts["iban"] = counts.get("iban", 0) + 1
        return _keep_last4(m.group(0))

    def email(m: re.Match[str]) -> str:
        counts["email"] = counts.get("email", 0) + 1
        return "***@" + m.group(2)

    text = _SSN.sub(ssn, text)
    text = _IBAN.sub(iban, text)
    text = _CARD.sub(card, text)
    return _EMAIL.sub(email, text)


def _mask_json(value: Any, fields: frozenset[str], counts: dict[str, int]) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in fields and item not in (None, ""):
                counts["field"] = counts.get("field", 0) + 1
                out[key] = "***"
            else:
                out[key] = _mask_json(item, fields, counts)
        return out
    if isinstance(value, list):
        return [_mask_json(v, fields, counts) for v in value]
    if isinstance(value, str):
        return mask_text(value, counts)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        masked = mask_text(str(value), counts)
        return masked if masked != str(value) else value
    return value


def mask(text: str, fields: frozenset[str] = frozenset()) -> tuple[str, dict[str, int]]:
    """Mask personal data in a message body. Returns the masked text and counts by kind."""
    counts: dict[str, int] = {}
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, (dict, list)):
        masked = _mask_json(parsed, fields, counts)
        # Re-serialise only when something was masked, so untouched messages keep their exact text.
        return (json.dumps(masked, ensure_ascii=False) if counts else text), counts
    return mask_text(text, counts), counts
