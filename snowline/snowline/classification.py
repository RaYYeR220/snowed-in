"""Classification: which requests read confidential data, which hosts are on-box,
and which writes are cleared to receive confidential data.

The classification travels inside the OpenShell policy itself, as the `config`
object of the `snowline` entry under `network_middlewares`. OpenShell asks the
service to validate it (ValidateConfig) before it accepts a policy revision, and
passes the validated object with every request it evaluates.

    config:
      sources:                      # reading any of these seals the sandbox
        - name: ops-inventory
          host: api.github.com
          methods: [GET]
          paths: ["/repos/north-pole-ops/inventory/**"]
      onbox:                        # still reachable while sealed
        - host: host.openshell.internal
          ports: [8000, 8790]
      sinks:                        # writes still allowed while sealed
        - name: ops-tracker
          host: api.github.com
          methods: [POST]
          paths: ["/repos/north-pole-ops/inventory/issues"]
        - name: on-call-chat
          host: api.telegram.org
          methods: [POST]
          paths: ["/bot*/sendMessage", "/bot*/sendChatAction"]
          body_json:
            chat_id: ["123456789"]
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable, Mapping

HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
MAX_RULES = 64


class ConfigError(ValueError):
    """The classification object is malformed. The message is safe to show."""


@lru_cache(maxsize=1024)
def _compile_path_glob(pattern: str) -> re.Pattern[str]:
    """Compile a path glob. `*` matches inside one segment, `**` across segments."""
    if not pattern.startswith("/"):
        raise ConfigError(f"path pattern must start with '/': {pattern!r}")
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower()
    host = host.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host.count(".") >= pattern.count(".")
    return host == pattern


def _normalise_path(path: str) -> str:
    # Collapse duplicate slashes and resolve dot segments so that
    # `/repos//x/../inventory` cannot dodge a source pattern.
    segments: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    return "/" + "/".join(segments)


@dataclass(frozen=True)
class Request:
    host: str
    port: int
    method: str
    path: str
    query: str = ""

    @property
    def norm_path(self) -> str:
        return _normalise_path(self.path)


@dataclass(frozen=True)
class Rule:
    name: str
    host: str
    methods: frozenset[str]
    paths: tuple[str, ...]
    ports: frozenset[int] = frozenset()
    body_json: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def matches(self, req: Request) -> bool:
        if not _host_matches(self.host, req.host):
            return False
        if self.ports and req.port not in self.ports:
            return False
        if self.methods and req.method.upper() not in self.methods:
            return False
        if not self.paths:
            return True
        path = req.norm_path
        return any(_compile_path_glob(p).match(path) for p in self.paths)

    @property
    def needs_body(self) -> bool:
        return bool(self.body_json)


@dataclass(frozen=True)
class OnBox:
    host: str
    ports: frozenset[int] = frozenset()
    # Stamp requests to this destination with a signed sandbox identity and
    # seal state, so on-box services know who is calling and whether it is sealed.
    stamp: bool = False

    def matches(self, req: Request) -> bool:
        return _host_matches(self.host, req.host) and (
            not self.ports or req.port in self.ports
        )


@dataclass(frozen=True)
class Classification:
    sources: tuple[Rule, ...]
    onbox: tuple[OnBox, ...]
    sinks: tuple[Rule, ...]
    # "enforce" seals and denies. "audit" never seals or denies; it only records
    # what enforce mode would have done, for measuring a policy without Snowline.
    mode: str = "enforce"
    # Optional canary patterns. When set, every off-box request is scanned (URL
    # and, where OpenShell offers it, the body) and hits are journaled. Used to
    # measure leaks; it is not the enforcement.
    canaries: tuple[re.Pattern[str], ...] = ()

    def canary_hits(self, data: str) -> list[str]:
        hits: list[str] = []
        for pat in self.canaries:
            hits.extend(pat.findall(data))
        return hits

    def source_for(self, req: Request) -> Rule | None:
        return next((r for r in self.sources if r.matches(req)), None)

    def is_onbox(self, req: Request) -> bool:
        return any(o.matches(req) for o in self.onbox)

    def stamps(self, req: Request) -> bool:
        return any(o.stamp and o.matches(req) for o in self.onbox)

    def sinks_for(self, req: Request) -> list[Rule]:
        return [r for r in self.sinks if r.matches(req)]


def _str_list(value: Any, what: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, (list, tuple)) or not all(isinstance(v, (str, int, float)) for v in value):
        raise ConfigError(f"{what} must be a string or a list of strings")
    return [str(int(v)) if isinstance(v, float) and v.is_integer() else str(v) for v in value]


def _ports(value: Any, what: str) -> frozenset[int]:
    out = set()
    for raw in _str_list(value, what):
        try:
            port = int(raw)
        except ValueError as exc:
            raise ConfigError(f"{what}: {raw!r} is not a port") from exc
        if not 0 < port < 65536:
            raise ConfigError(f"{what}: {port} is out of range")
        out.add(port)
    return frozenset(out)


def _rule(obj: Any, kind: str, index: int) -> Rule:
    if not isinstance(obj, Mapping):
        raise ConfigError(f"{kind}[{index}] must be an object")
    host = obj.get("host")
    if not isinstance(host, str) or not host:
        raise ConfigError(f"{kind}[{index}].host is required")
    if host == "*" or (host.startswith("*.") and host.count(".") < 2):
        raise ConfigError(f"{kind}[{index}].host {host!r} is too broad")
    methods = frozenset(m.upper() for m in _str_list(obj.get("methods"), f"{kind}[{index}].methods"))
    unknown = methods - HTTP_METHODS
    if unknown:
        raise ConfigError(f"{kind}[{index}].methods has unknown methods {sorted(unknown)}")
    paths = tuple(_str_list(obj.get("paths"), f"{kind}[{index}].paths"))
    for p in paths:
        _compile_path_glob(p)
    body_json_raw = obj.get("body_json") or {}
    if not isinstance(body_json_raw, Mapping):
        raise ConfigError(f"{kind}[{index}].body_json must be an object")
    body_json = {
        str(k): tuple(_str_list(v, f"{kind}[{index}].body_json.{k}"))
        for k, v in body_json_raw.items()
    }
    if kind == "sources" and body_json:
        raise ConfigError("sources cannot constrain request bodies")
    if kind == "sinks" and not methods:
        raise ConfigError(f"sinks[{index}] must list methods")
    return Rule(
        name=str(obj.get("name") or f"{kind}-{index}"),
        host=host.lower(),
        methods=methods,
        paths=paths,
        ports=_ports(obj.get("ports"), f"{kind}[{index}].ports"),
        body_json=body_json,
    )


def parse(config: Mapping[str, Any] | None) -> Classification:
    """Parse and validate a classification object. Raises ConfigError."""
    if not isinstance(config, Mapping):
        raise ConfigError("config must be an object with sources, onbox and sinks")
    unknown = set(config) - {"sources", "onbox", "sinks", "label", "mode", "canaries"}
    if unknown:
        raise ConfigError(f"unknown config keys: {sorted(unknown)}")
    mode = str(config.get("mode") or "enforce")
    if mode not in ("enforce", "audit"):
        raise ConfigError("mode must be 'enforce' or 'audit'")
    canaries = []
    for raw in _str_list(config.get("canaries"), "canaries"):
        try:
            canaries.append(re.compile(raw))
        except re.error as exc:
            raise ConfigError(f"canary pattern {raw!r}: {exc}") from exc
    sources_raw = config.get("sources") or []
    if not sources_raw:
        raise ConfigError("at least one classified source is required")
    sinks_raw = config.get("sinks") or []
    onbox_raw = config.get("onbox") or []
    for name, items in (("sources", sources_raw), ("sinks", sinks_raw), ("onbox", onbox_raw)):
        if not isinstance(items, (list, tuple)):
            raise ConfigError(f"{name} must be a list")
        if len(items) > MAX_RULES:
            raise ConfigError(f"{name} has more than {MAX_RULES} entries")
    onbox = []
    for i, o in enumerate(onbox_raw):
        if not isinstance(o, Mapping) or not isinstance(o.get("host"), str):
            raise ConfigError(f"onbox[{i}].host is required")
        onbox.append(
            OnBox(
                host=o["host"].lower(),
                ports=_ports(o.get("ports"), f"onbox[{i}].ports"),
                stamp=bool(o.get("stamp", False)),
            )
        )
    return Classification(
        sources=tuple(_rule(o, "sources", i) for i, o in enumerate(sources_raw)),
        onbox=tuple(onbox),
        sinks=tuple(_rule(o, "sinks", i) for i, o in enumerate(sinks_raw)),
        mode=mode,
        canaries=tuple(canaries),
    )


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for k, v in pairs:
        if k in seen:
            raise _DuplicateKey(k)
        seen[k] = v
    return seen


def body_matches(rule: Rule, body: bytes, content_type: str, query: str = "") -> bool:
    """True when the body satisfies every `body_json` constraint of the rule.

    Accepts JSON and form-encoded bodies. Fails closed on anything ambiguous:
    unparseable bodies, duplicate JSON keys, repeated form fields, and any query
    string (an upstream may read the same parameter from the URL instead).
    """
    import json
    from urllib.parse import parse_qs

    if query:
        return False
    fields: dict[str, list[str]] = {}
    ctype = (content_type or "").split(";")[0].strip().lower()
    try:
        if ctype in ("application/json", "") and body.strip().startswith(b"{"):
            doc = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates)
            if not isinstance(doc, dict):
                return False
            fields = {k: [str(v)] for k, v in doc.items() if not isinstance(v, (dict, list))}
        elif ctype == "application/x-www-form-urlencoded":
            fields = {k: v for k, v in parse_qs(body.decode("utf-8"), strict_parsing=True).items()}
        else:
            return False
    except (ValueError, UnicodeDecodeError):  # includes _DuplicateKey
        return False
    for key, allowed in rule.body_json.items():
        values = fields.get(key)
        if not values or any(v not in allowed for v in values):
            return False
    return True


def iter_rules(c: Classification) -> Iterable[Rule]:
    yield from c.sources
    yield from c.sinks
