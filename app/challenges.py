"""ACME DNS-01 challenge state for the svc.test. zone.

Operators register one TXT value per ACME order id against a validation name
(for both ``svc.test.`` and ``*.svc.test.`` certificates that name is
``_acme-challenge.svc.test.``). The authoritative DNS server answers TXT
queries for a validation name with the values of *all* orders that currently
reference it, de-duplicated. A value disappears only when the last order that
references it is cleaned up.

The database is the source of truth. The immutable :class:`ChallengeView` is
swapped in memory only after a successful commit, so previously served answers
keep working when a write fails; a restart rebuilds the view from committed
rows.
"""

from .store import ChallengeValueConflict
from .zone import ZONE, fqdn

ACME_PREFIX = "_acme-challenge."
MAX_TXT_LEN = 255


class ChallengeInputError(ValueError):
    """An operator-supplied registration field is malformed."""


def normalize_challenge_name(raw):
    """Turn an operator-supplied domain or validation name into its FQDN.

    Accepts the certificate domain (``svc.test``, ``*.svc.test``,
    ``foo.svc.test``), a relative label, or the validation name itself.
    The wildcard is not part of DNS-01: ``*.svc.test.`` validates through
    ``_acme-challenge.svc.test.`` just like the apex does. An empty value
    defaults to the zone apex's validation name, which is where both
    ``svc.test.`` and ``*.svc.test.`` orders are validated.
    """
    text = (raw or "").strip().lower()
    if not text:
        return ACME_PREFIX + ZONE
    if text.startswith("*."):
        text = text[2:]
    text = text.rstrip(".")
    if not text:
        return ACME_PREFIX + ZONE
    # zone apex: svc.test / svc.test. -> _acme-challenge.svc.test.
    if text == ZONE[:-1] or text == ACME_PREFIX + ZONE[:-1]:
        return ACME_PREFIX + ZONE
    try:
        name = fqdn(text)
    except ValueError as exc:
        raise ChallengeInputError(str(exc)) from exc
    if name.startswith(ACME_PREFIX):
        return name
    return ACME_PREFIX + name


def normalize_value(raw):
    """Validate one ACME TXT value (a single DNS character-string).

    Operators often paste the value with surrounding quotes (as it appears in
    DNS tooling output); those are stripped before validation.
    """
    if raw is None:
        raise ChallengeInputError("TXT value is required")
    value = str(raw).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if not value:
        raise ChallengeInputError("TXT value is required")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ChallengeInputError("TXT value must not contain control characters")
    if len(value.encode("utf-8")) > MAX_TXT_LEN:
        raise ChallengeInputError(f"TXT value is longer than {MAX_TXT_LEN} bytes")
    return value


def normalize_order_id(raw):
    order = str(raw or "").strip()
    if not order:
        raise ChallengeInputError("order id is required")
    if len(order) > 200:
        raise ChallengeInputError("order id is too long")
    return order


class ChallengeView:
    """Immutable view of all active challenges, as served to DNS.

    ``by_name`` maps a validation FQDN to the de-duplicated, order-preserving
    tuple of TXT values of every active order referencing it.
    """

    __slots__ = ("by_name", "by_order")

    def __init__(self, rows):
        by_name = {}
        by_order = {}
        for row in sorted(rows, key=lambda r: (r.get("created_at", ""), r["order_id"])):
            by_order[row["order_id"]] = row
            values = by_name.setdefault(row["name"], [])
            if row["value"] not in values:
                values.append(row["value"])
        self.by_name = {name: tuple(values) for name, values in by_name.items()}
        self.by_order = by_order

    def values(self, name):
        return self.by_name.get(name, ())

    def has(self, name):
        return name in self.by_name

    def order(self, order_id):
        return self.by_order.get(order_id)

    def active(self):
        return [
            {
                "order_id": row["order_id"],
                "name": row["name"],
                "value": row["value"],
                "created_at": row.get("created_at", ""),
                "updated_at": row.get("updated_at", ""),
            }
            for row in sorted(
                self.by_order.values(), key=lambda r: (r["name"], r["created_at"], r["order_id"])
            )
        ]

    def signature(self):
        """Order-independent identity of the active set (for resync checks)."""
        return frozenset(
            (row["order_id"], row["name"], row["value"]) for row in self.by_order.values()
        )


EMPTY_VIEW = ChallengeView([])


def load_view(store):
    return ChallengeView(store.active_challenges())


__all__ = [
    "ACME_PREFIX",
    "ChallengeInputError",
    "ChallengeValueConflict",
    "ChallengeView",
    "EMPTY_VIEW",
    "load_view",
    "normalize_challenge_name",
    "normalize_order_id",
    "normalize_value",
]
