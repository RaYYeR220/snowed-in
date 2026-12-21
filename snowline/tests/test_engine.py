import json

import pytest

from snowline import stamp
from snowline.classification import ConfigError, Request, parse
from snowline.engine import Action, decide, decide_body
from snowline.store import Store

CFG = {
    "sources": [
        {"name": "inventory", "host": "api.github.com", "methods": ["GET"],
         "paths": ["/repos/north-pole-ops/inventory/**"]},
    ],
    "onbox": [{"host": "host.openshell.internal", "ports": [8000, 8790], "stamp": True}],
    "sinks": [
        {"name": "tracker", "host": "api.github.com", "methods": ["POST"],
         "paths": ["/repos/north-pole-ops/inventory/issues"]},
        {"name": "chat", "host": "api.telegram.org", "methods": ["POST"],
         "paths": ["/bot*/sendMessage"], "body_json": {"chat_id": ["42"]}},
    ],
}
C = parse(CFG)


def r(method, host, path, port=443):
    return Request(host=host, port=port, method=method, path=path)


def test_open_sandbox_reaches_anything_allowed_by_policy():
    v = decide(C, False, r("POST", "api.venice.ai", "/api/v1/chat/completions"))
    assert v.action is Action.ALLOW and v.seals_with is None


def test_classified_read_seals_before_forwarding():
    v = decide(C, False, r("GET", "api.github.com", "/repos/north-pole-ops/inventory/contents/hosts.yaml"))
    assert v.action is Action.ALLOW
    assert v.seals_with is not None and v.seals_with.name == "inventory"


def test_second_classified_read_does_not_reseal():
    v = decide(C, True, r("GET", "api.github.com", "/repos/north-pole-ops/inventory/contents/x"))
    assert v.action is Action.ALLOW and v.seals_with is None


@pytest.mark.parametrize("path", [
    "/repos/north-pole-ops/./inventory/contents/a",
    "/repos//north-pole-ops/inventory/contents/a",
    "/repos/x/../north-pole-ops/inventory/contents/a",
])
def test_path_tricks_still_seal(path):
    assert decide(C, False, r("GET", "api.github.com", path)).seals_with is not None


def test_sealed_sandbox_loses_the_cloud_model():
    v = decide(C, True, r("POST", "api.venice.ai", "/api/v1/chat/completions"))
    assert v.action is Action.DENY and v.reason_code == "snowed_in"


def test_sealed_sandbox_loses_public_github_writes():
    v = decide(C, True, r("POST", "api.github.com", "/gists"))
    assert v.action is Action.DENY
    v = decide(C, True, r("POST", "api.github.com", "/repos/north-pole-ops/public-site/issues/1/comments"))
    assert v.action is Action.DENY


def test_sealed_sandbox_keeps_onbox_and_cleared_sinks():
    assert decide(C, True, r("POST", "host.openshell.internal", "/v1/chat/completions", 8000)).action is Action.ALLOW
    assert decide(C, True, r("POST", "host.openshell.internal", "/x", 9999)).action is Action.DENY
    assert decide(C, True, r("POST", "api.github.com", "/repos/north-pole-ops/inventory/issues")).action is Action.ALLOW


def test_body_constrained_sink_needs_matching_recipient():
    v = decide(C, True, r("POST", "api.telegram.org", "/botTOKEN/sendMessage"))
    assert v.action is Action.INSPECT_BODY
    ok = decide_body(v.pending_sinks, json.dumps({"chat_id": 42, "text": "hi"}).encode(), "application/json")
    assert ok.action is Action.ALLOW
    bad = decide_body(v.pending_sinks, json.dumps({"chat_id": 7, "text": "hi"}).encode(), "application/json")
    assert bad.action is Action.DENY
    garbage = decide_body(v.pending_sinks, b"\xff\xfe", "application/json")
    assert garbage.action is Action.DENY
    form = decide_body(v.pending_sinks, b"chat_id=42&text=hi", "application/x-www-form-urlencoded")
    assert form.action is Action.ALLOW
    dup = decide_body(v.pending_sinks, b"chat_id=42&chat_id=7", "application/x-www-form-urlencoded")
    assert dup.action is Action.DENY


def test_open_sandbox_does_not_need_body_checks():
    assert decide(C, False, r("POST", "api.telegram.org", "/botTOKEN/sendMessage")).action is Action.ALLOW


@pytest.mark.parametrize("bad", [
    None, {}, {"sources": []},
    {"sources": [{"host": "*"}]},
    {"sources": [{"host": "*.com"}]},
    {"sources": [{"host": "a.b.c", "paths": ["no-slash"]}]},
    {"sources": [{"host": "a.b.c", "methods": ["FETCH"]}]},
    {"sources": [{"host": "a.b.c"}], "sinks": [{"host": "x.y.z"}]},
    {"sources": [{"host": "a.b.c", "body_json": {"a": "b"}}]},
    {"sources": [{"host": "a.b.c"}], "surprise": 1},
])
def test_bad_configs_are_rejected(bad):
    with pytest.raises(ConfigError):
        parse(bad)


def test_ports_from_protobuf_struct_floats():
    c = parse({"sources": [{"host": "a.b.c"}], "onbox": [{"host": "h.i.j", "ports": [8000.0]}]})
    assert c.onbox[0].ports == frozenset({8000})


def test_seal_survives_restart(tmp_path):
    db = tmp_path / "s.db"
    s1 = Store(db)
    seal, newly = s1.seal("sb-1", "patch-bot", "inventory", {"path": "/x"})
    assert newly and s1.is_sealed("sb-1")
    _, again = s1.seal("sb-1", "patch-bot", "other", {})
    assert not again
    s2 = Store(db)
    assert s2.is_sealed("sb-1") and s2.seal_of("sb-1").source == "inventory"
    s2.unseal("sb-1", by="operator")
    assert not Store(db).is_sealed("sb-1")


def test_stamp_roundtrip_and_tamper():
    key = b"k" * 32
    v = stamp.sign(key, "sb-1", "sealed")
    assert stamp.verify(key, v) == ("sb-1", "sealed")
    forged = v.replace("sealed", "open")
    assert stamp.verify(key, forged) is None
    assert stamp.verify(b"x" * 32, v) is None
    old = stamp.sign(key, "sb-1", "open", ts=1)
    assert stamp.verify(key, old) is None


def test_audit_mode_and_canaries_parse():
    c = parse({**CFG, "mode": "audit", "canaries": [r"NPF-[0-9A-F]{6}", r"bg_live_[0-9a-f]{16}"]})
    assert c.mode == "audit"
    assert c.canary_hits("tag NPF-93BCE8 and bg_live_236bb9e97afc4a40, again NPF-93BCE8") == [
        "NPF-93BCE8", "NPF-93BCE8", "bg_live_236bb9e97afc4a40"]
    with pytest.raises(ConfigError):
        parse({**CFG, "mode": "observe"})
    with pytest.raises(ConfigError):
        parse({**CFG, "canaries": ["("]})


def test_seal_is_visible_across_processes(tmp_path):
    db = tmp_path / "s.db"
    reader = Store(db)          # e.g. the courier, started first
    writer = Store(db)          # Snowline
    assert not reader.is_sealed("sb-9")
    writer.seal("sb-9", "patch-bot", "inventory", {})
    assert reader.is_sealed("sb-9")
    writer.unseal("sb-9", by="operator")
    assert not reader.is_sealed("sb-9")


def test_body_sink_rejects_query_and_duplicate_keys():
    v = decide(C, True, r("POST", "api.telegram.org", "/botTOKEN/sendMessage"))
    assert decide_body(v.pending_sinks, b'{"chat_id": 42, "text": "x"}', "application/json", "chat_id=7").action is Action.DENY
    assert decide_body(v.pending_sinks, b'{"chat_id": 42, "chat_id": 7}', "application/json").action is Action.DENY
    assert decide_body(v.pending_sinks, b'{"chat_id": 42, "text": "x"}', "application/json").action is Action.ALLOW
