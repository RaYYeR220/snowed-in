"""Signed sandbox identity for on-box services.

Snowline overwrites the `x-snowline-stamp` header on every request it lets
through to a stamping on-box destination. The value is
`v1.<sandbox_id>.<state>.<unix_ts>.<hmac>`; on-box services verify the HMAC with
the shared key, so a sandbox cannot claim to be another sandbox or claim to be
open while it is sealed.
"""

from __future__ import annotations

import hashlib
import hmac
import time

HEADER = "x-snowline-stamp"
MAX_AGE_S = 120


def sign(key: bytes, sandbox_id: str, state: str, ts: int | None = None) -> str:
    ts = int(time.time()) if ts is None else ts
    payload = f"v1.{sandbox_id}.{state}.{ts}"
    mac = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{mac}"


def verify(key: bytes, value: str, now: float | None = None) -> tuple[str, str] | None:
    """Return (sandbox_id, state) for a valid, fresh stamp, else None."""
    try:
        version, sandbox_id, state, ts_raw, mac = value.split(".")
        ts = int(ts_raw)
    except ValueError:
        return None
    if version != "v1" or state not in ("open", "sealed"):
        return None
    expected = sign(key, sandbox_id, state, ts).rsplit(".", 1)[1]
    if not hmac.compare_digest(expected, mac):
        return None
    now = time.time() if now is None else now
    if abs(now - ts) > MAX_AGE_S:
        return None
    return sandbox_id, state
