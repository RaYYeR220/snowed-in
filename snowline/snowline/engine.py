"""The decision function. Pure: no I/O, so every rule is unit-testable.

A sandbox is either OPEN or SEALED. It becomes SEALED the moment it sends a
request to a classified source, before that request is forwarded, so the
classified response can never reach a sandbox that is still allowed to talk to
the outside. Once sealed it stays sealed (the taint is sticky): only on-box
destinations, further classified reads, and cleared sinks remain reachable.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .classification import Classification, Request, Rule, body_matches


class Action(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    INSPECT_BODY = "inspect_body"


@dataclass(frozen=True)
class Verdict:
    action: Action
    # Set when this request seals the sandbox: the source rule it matched.
    seals_with: Rule | None = None
    # Stable, audit-safe code. OpenShell may return it to the sandbox.
    reason_code: str = ""
    # Human-readable explanation for our own event log (never sent upstream).
    note: str = ""
    # Sinks whose body constraints must be checked when action is INSPECT_BODY.
    pending_sinks: tuple[Rule, ...] = ()


ALLOW_OPEN = Verdict(Action.ALLOW, note="open")


def decide(c: Classification, sealed: bool, req: Request) -> Verdict:
    source = c.source_for(req)
    if source is not None:
        return Verdict(
            Action.ALLOW,
            seals_with=None if sealed else source,
            reason_code="classified_read",
            note=f"read of classified source '{source.name}'",
        )
    if not sealed:
        return ALLOW_OPEN
    if c.is_onbox(req):
        return Verdict(Action.ALLOW, reason_code="onbox", note=f"{req.host}:{req.port} is on-box")
    sinks = c.sinks_for(req)
    if sinks:
        unconditional = next((s for s in sinks if not s.needs_body), None)
        if unconditional is not None:
            return Verdict(
                Action.ALLOW,
                reason_code="cleared_sink",
                note=f"cleared sink '{unconditional.name}'",
            )
        return Verdict(
            Action.INSPECT_BODY,
            reason_code="cleared_sink_pending",
            note="sink requires body check",
            pending_sinks=tuple(sinks),
        )
    return Verdict(
        Action.DENY,
        reason_code="snowed_in",
        note=f"sealed sandbox may not reach {req.method} {req.host}{req.norm_path}",
    )


def decide_body(pending: tuple[Rule, ...], body: bytes, content_type: str, query: str = "") -> Verdict:
    for sink in pending:
        if body_matches(sink, body, content_type, query):
            return Verdict(Action.ALLOW, reason_code="cleared_sink", note=f"cleared sink '{sink.name}' (body checked)")
    return Verdict(
        Action.DENY,
        reason_code="snowed_in_recipient",
        note="sealed sandbox may only write to cleared recipients",
    )
