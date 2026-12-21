"""OpenShell supervisor middleware service (HTTP hooks, protocol 1.0).

OpenShell calls this service for every HTTP request a sandbox makes to a host
the policy attaches `snowline` to, after network-policy admission and before
credentials are injected. We answer on the request preflight, so a seal is
durable before the classified request is forwarded.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
from typing import Any, AsyncIterator

import grpc
from google.protobuf.json_format import MessageToDict

from . import __version__, stamp
from ._pb import extension_pb2 as ext
from ._pb import supervisor_middleware_pb2 as pb
from ._pb import supervisor_middleware_pb2_grpc as pbg
from .classification import Classification, ConfigError, Request, parse
from .engine import Action, Verdict, decide, decide_body
from .store import Store

log = logging.getLogger("snowline")

MANIFEST_NAME = "snowed-in/snowline"
CONTRACT = "openshell.supervisor-middleware.contract"
HTTP_HOOKS = "openshell.supervisor-middleware.http-hooks"
MAX_BODY = 2 * 1024 * 1024
REQUEST_PHASE = pb.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS


async def _run(*argv: str, timeout: float = 60.0) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "timed out"
    return proc.returncode or 0, out.decode(errors="replace")


class SealHooks:
    """Defence in depth after a seal. The middleware already denies every
    off-box request synchronously; these steps make the seal visible in
    OpenShell itself:

    1. detach the providers that only an open sandbox may use, so their
       credentials and endpoints leave the effective policy;
    2. optionally load a sealed base policy revision;
    3. prove the resulting effective policy against the sealed boundary.
    """

    def __init__(
        self,
        sealed_policy_dir: str | None = None,
        detach: tuple[str, ...] = (),
        boundary: str | None = None,
        openshell_bin: str = "openshell",
        prover_bin: str = "openshell-prover",
    ):
        self.sealed_policy_dir = sealed_policy_dir
        self.detach = detach
        self.boundary = boundary
        self.openshell_bin = openshell_bin
        self.prover_bin = prover_bin

    async def on_sealed(self, store: Store, sandbox_id: str, sandbox_name: str) -> None:
        if self.boundary:
            # What the sandbox could still reach at the moment it sealed.
            await self.prove(store, sandbox_id, sandbox_name, phase="at_seal")
        for provider in self.detach:
            rc, out = await _run(self.openshell_bin, "sandbox", "provider", "detach", sandbox_name, provider, "--wait")
            store.record(sandbox_id, sandbox_name, "provider_detached",
                         {"provider": provider, "ok": rc == 0, "output": out[-600:]})
            log.info("detached %s from %s rc=%s", provider, sandbox_name, rc)

        if self.sealed_policy_dir:
            candidates = [
                os.path.join(self.sealed_policy_dir, f"{sandbox_name}.yaml"),
                os.path.join(self.sealed_policy_dir, "default.yaml"),
            ]
            policy = next((p for p in candidates if os.path.exists(p)), None)
            if policy:
                rc, out = await _run(self.openshell_bin, "policy", "set", sandbox_name, "--policy", policy, "--wait")
                store.record(sandbox_id, sandbox_name, "policy_set",
                             {"ok": rc == 0, "policy": os.path.basename(policy), "output": out[-600:]})

        if self.boundary:
            await self.prove(store, sandbox_id, sandbox_name, phase="sealed")

    async def prove(self, store: Store, sandbox_id: str, sandbox_name: str, phase: str = "manual") -> dict[str, Any]:
        rc, effective = await _run(self.openshell_bin, "sandbox", "get", sandbox_name, "--policy-only")
        if rc != 0:
            result = {"result": "error", "reason": effective[-600:]}
        else:
            import tempfile

            import yaml

            # The prover does not model supervisor middleware. Middleware runs
            # after network admission and can only deny or narrow a request, so
            # proving the policy without it over-approximates what the sandbox
            # can reach: a within_boundary result stays sound.
            doc = yaml.safe_load(effective) or {}
            stripped = sorted((doc.pop("network_middlewares", None) or {}).keys())
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
                yaml.safe_dump(doc, fh, sort_keys=False)
                candidate = fh.name
            prc, out = await _run(self.prover_bin, "check", candidate, "--boundary", self.boundary, "--output", "json")
            try:
                result = json.loads(out)
            except ValueError:
                result = {"result": "error", "reason": out[-600:]}
            result["exit_code"] = prc
            result["effective_policy_sha256"] = hashlib.sha256(effective.encode()).hexdigest()[:16]
            result["middleware_stripped"] = stripped
            os.unlink(candidate)
        result.pop("inputs", None)
        store.record(sandbox_id, sandbox_name, "proof",
                     {"boundary": os.path.basename(self.boundary or ""), "phase": phase, **result})
        log.info("prover for %s: %s", sandbox_name, result.get("result"))
        return result


class Snowline(pbg.SupervisorMiddlewareServicer, pbg.HttpHooksServicer):
    def __init__(self, store: Store, stamp_key: bytes | None, hooks: SealHooks):
        self.store = store
        self.stamp_key = stamp_key
        self.hooks = hooks
        self._configs: dict[str, Classification] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    # --- discovery -----------------------------------------------------
    async def Describe(self, request: pb.MiddlewareDescribeRequest, context: grpc.aio.ServicerContext) -> pb.MiddlewareManifest:
        gw = request.gateway
        if gw.protocol_version.major and gw.protocol_version.major != 1:
            await context.abort(grpc.StatusCode.FAILED_PRECONDITION, "snowline speaks middleware protocol 1.x")
        if gw.supported_capabilities and HTTP_HOOKS not in gw.supported_capabilities:
            await context.abort(grpc.StatusCode.FAILED_PRECONDITION, "gateway lacks HTTP hooks")
        return pb.MiddlewareManifest(
            name=MANIFEST_NAME,
            service_version=__version__,
            bindings=[
                pb.MiddlewareBinding(
                    operation=pb.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
                    phase=REQUEST_PHASE,
                    max_payload_bytes=MAX_BODY,
                )
            ],
            extension=ext.PeerMetadata(
                protocol_version=ext.ProtocolVersion(major=1, minor=0),
                implementation_name=MANIFEST_NAME,
                implementation_version=__version__,
                supported_capabilities=[CONTRACT, HTTP_HOOKS],
                required_capabilities=[HTTP_HOOKS],
            ),
        )

    async def ValidateConfig(self, request: pb.ValidateConfigRequest, context: grpc.aio.ServicerContext) -> pb.ValidateConfigResponse:
        try:
            self._config(request.config)
        except ConfigError as exc:
            return pb.ValidateConfigResponse(valid=False, reason=str(exc)[:4000])
        return pb.ValidateConfigResponse(valid=True)

    async def EvaluateHttpRequest(self, request: Any, context: grpc.aio.ServicerContext) -> Any:
        await context.abort(grpc.StatusCode.UNIMPLEMENTED, "snowline implements HTTP hooks only")

    async def EvaluateWebSocketSession(self, request_iterator: Any, context: grpc.aio.ServicerContext) -> Any:
        await context.abort(grpc.StatusCode.UNIMPLEMENTED, "snowline does not bind WebSocket messages")

    async def EvaluateHttpResponseHook(self, request_iterator: Any, context: grpc.aio.ServicerContext) -> Any:
        await context.abort(grpc.StatusCode.UNIMPLEMENTED, "snowline does not bind responses")

    # --- the request hook ----------------------------------------------
    async def EvaluateHttpRequestHook(
        self, request_iterator: AsyncIterator[pb.HttpRequestHookEvent], context: grpc.aio.ServicerContext
    ) -> AsyncIterator[pb.HttpRequestHookResult]:
        first = await anext(request_iterator, None)
        if first is None or first.WhichOneof("event") != "preflight":
            yield _deny("snowline_protocol", "first event was not a preflight")
            return
        pre = first.preflight
        ctx = pre.context
        sandbox_id = ctx.sandbox_id or "unknown"
        sandbox_name = ctx.sandbox or sandbox_id
        target = pre.request.target
        req = Request(
            host=target.host, port=int(target.port), method=target.method.upper(),
            path=target.path or "/", query=target.query,
        )
        try:
            cfg = self._config(pre.config)
        except ConfigError as exc:
            # A policy carrying an invalid classification must not let traffic through.
            yield _deny("snowline_bad_config", str(exc))
            return

        process = ctx.originating_process.binary if ctx.HasField("originating_process") else ""
        evt = {
            "method": req.method, "host": req.host, "port": req.port, "path": req.norm_path,
            "process": process, "request_id": ctx.request_id,
        }
        audit = cfg.mode == "audit"
        sealed = False if audit else self.store.is_sealed(sandbox_id)
        verdict = decide(cfg, sealed, req)

        if verdict.seals_with is not None:
            if audit:
                # Record what enforce mode would have done; keep the sandbox open.
                self.store.record(sandbox_id, sandbox_name, "would_seal", {**evt, "source": verdict.seals_with.name})
            else:
                # Durable before the classified request is forwarded.
                _, newly = self.store.seal(sandbox_id, sandbox_name, verdict.seals_with.name, evt)
                if newly:
                    self.store.record(sandbox_id, sandbox_name, "sealed", {**evt, "source": verdict.seals_with.name})
                    log.warning("SEALED %s by %s %s%s", sandbox_name, req.method, req.host, req.norm_path)
                    self._spawn(self.hooks.on_sealed(self.store, sandbox_id, sandbox_name))
                sealed = True

        if verdict.action is Action.DENY:
            self._log(sandbox_id, sandbox_name, "deny", evt, verdict.reason_code, verdict.note)
            yield _deny(verdict.reason_code, verdict.note)
            return

        offbox = not cfg.is_onbox(req)
        scan = bool(cfg.canaries) and offbox
        if scan:
            url_hits = cfg.canary_hits(req.norm_path + "?" + req.query)
            if url_hits:
                self._canary(sandbox_id, sandbox_name, evt, url_hits, "url", sealed)

        needs_body = verdict.action is Action.INSPECT_BODY or (scan and req.method not in ("GET", "HEAD"))
        if needs_body:
            if pb.HTTP_BODY_MODE_WHOLE_BODY not in pre.permitted_body_modes:
                if verdict.action is Action.INSPECT_BODY:
                    self._log(sandbox_id, sandbox_name, "deny", evt, "snowed_in_body_unavailable", "body not inspectable")
                    yield _deny("snowed_in_body_unavailable", "sealed write needs a body check")
                    return
                reasons = [pb.HttpBodyUnavailableReason.Name(u.reason) for u in pre.unavailable_body_modes]
                self.store.record(sandbox_id, sandbox_name, "uninspected", {**evt, "reasons": reasons})
                yield _continue([])
                return
            limit = min(MAX_BODY, pre.limits.max_whole_body_bytes or MAX_BODY)
            yield pb.HttpRequestHookResult(
                preflight_result=pb.HttpPreflightResult(
                    inspect=pb.HttpInspect(whole_body=pb.HttpWholeBodyMode(max_body_bytes=limit))
                )
            )
            content_type = next((h.value for h in pre.request.headers if h.name.lower() == "content-type"), "")
            body: bytes | None = None
            async for event in request_iterator:
                kind = event.WhichOneof("event")
                if kind == "begin":
                    content_type = next(
                        (h.value for h in event.begin.headers if h.name.lower() == "content-type"), content_type
                    )
                elif kind == "whole_body":
                    body = event.whole_body.data
                    break
                elif kind == "session_end":
                    return
            if body is None:
                return
            if verdict.action is Action.INSPECT_BODY:
                verdict = decide_body(verdict.pending_sinks, body, content_type, req.query)
                if verdict.action is not Action.ALLOW:
                    self._log(sandbox_id, sandbox_name, "deny", evt, verdict.reason_code, verdict.note)
                    yield _deny(verdict.reason_code, verdict.note)
                    return
            if scan:
                hits = cfg.canary_hits(body.decode("utf-8", errors="replace"))
                if hits:
                    self._canary(sandbox_id, sandbox_name, {**evt, "body_bytes": len(body)}, hits, "body", sealed)
            self._log(sandbox_id, sandbox_name, "allow", evt, verdict.reason_code or "open", verdict.note)
            yield pb.HttpRequestHookResult(whole_body_result=pb.HttpWholeBodyResult(unchanged=pb.HttpUnchanged()))
            return

        mutations = []
        if self.stamp_key and cfg.stamps(req):
            state = "sealed" if sealed else "open"
            mutations.append(
                pb.HeaderMutation(
                    write=pb.WriteHeader(
                        name=stamp.HEADER,
                        value=stamp.sign(self.stamp_key, sandbox_id, state),
                        on_existing=pb.EXISTING_HEADER_ACTION_OVERWRITE,
                    )
                )
            )
        self._log(sandbox_id, sandbox_name, "allow", evt, verdict.reason_code or "open", verdict.note)
        yield _continue(mutations)

    # --- helpers --------------------------------------------------------
    def _config(self, struct: Any) -> Classification:
        raw = MessageToDict(struct) if struct is not None else {}
        key = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
        cfg = self._configs.get(key)
        if cfg is None:
            cfg = parse(raw)
            if len(self._configs) > 64:
                self._configs.clear()
            self._configs[key] = cfg
        return cfg

    def _log(self, sandbox_id: str, name: str, decision: str, evt: dict[str, Any], code: str, note: str) -> None:
        self.store.record(sandbox_id, name, decision, {**evt, "reason_code": code, "note": note})

    def _canary(self, sandbox_id: str, name: str, evt: dict[str, Any], hits: list[str], where: str, sealed: bool) -> None:
        self.store.record(sandbox_id, name, "canary_egress", {
            **evt, "where": where, "hits": len(hits), "distinct": sorted(set(hits))[:50], "sealed": sealed,
        })

    def _spawn(self, coro: Any) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


def _continue(mutations: list[Any]) -> pb.HttpRequestHookResult:
    return pb.HttpRequestHookResult(
        preflight_result=pb.HttpPreflightResult(continue_without_body=pb.HttpContinue(), header_mutations=mutations)
    )


def _deny(code: str, note: str) -> pb.HttpRequestHookResult:
    return pb.HttpRequestHookResult(
        deny=pb.HttpDenial(diagnostics=pb.MiddlewareDiagnostics(reason=note[:4000], reason_code=code))
    )


async def serve(bind: str, db_path: str, stamp_key: bytes | None, hooks: SealHooks) -> None:
    store = Store(db_path)
    server = grpc.aio.server(
        options=[
            ("grpc.max_receive_message_length", 5 * 1024 * 1024),
            ("grpc.max_send_message_length", 5 * 1024 * 1024),
        ]
    )
    svc = Snowline(store, stamp_key, hooks)
    pbg.add_SupervisorMiddlewareServicer_to_server(svc, server)
    pbg.add_HttpHooksServicer_to_server(svc, server)
    server.add_insecure_port(bind)
    await server.start()
    log.info("snowline %s listening on %s (db %s, %d active seals)", __version__, bind, db_path,
             sum(1 for s in store.seals() if s.active))
    await server.wait_for_termination()
