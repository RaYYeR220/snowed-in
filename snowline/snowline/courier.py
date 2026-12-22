"""The courier: the only way out for a sealed sandbox, and the operator's console.

Runs on the host, next to Snowline. Two listeners:

* the sandbox API (reached from inside OpenShell as host.openshell.internal) —
  every request must carry a valid `x-snowline-stamp`, which Snowline signs and
  overwrites, so a sandbox cannot speak for another sandbox or claim to be open;
    GET  /v1/weather            -> is this sandbox open or snowed in, and why
    POST /v1/releases           -> ask a human to release text to a public destination
    GET  /v1/releases/{id}      -> the decision, and where it was published
* the console (loopback only): the live seal state, the decision journal and
  pending releases, plus the operator bot on Telegram for approvals.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from . import stamp
from .store import Store

log = logging.getLogger("courier")

SCHEMA = """
CREATE TABLE IF NOT EXISTS releases (
  id           TEXT PRIMARY KEY,
  created_at   REAL NOT NULL,
  sandbox_id   TEXT NOT NULL,
  sandbox_name TEXT NOT NULL,
  state        TEXT NOT NULL,
  destination  TEXT NOT NULL,
  text         TEXT NOT NULL,
  reason       TEXT NOT NULL,
  scan         TEXT NOT NULL,
  status       TEXT NOT NULL,
  decided_at   REAL,
  decided_by   TEXT,
  published    TEXT
);
"""


@dataclass
class Destination:
    name: str
    kind: str          # "github_comment"
    repo: str
    issue: int
    label: str


class ClassifiedIndex:
    """Lines and tokens of the classified sources, to flag release text that
    repeats them. It helps the human approver; it is not the enforcement."""

    TOKEN = re.compile(r"\b(?:NPF-[0-9A-F]{6}|bg_live_[0-9a-f]{16}|INC-\d{4}-\d{4})\b")
    IDENT = re.compile(r"\b(?:gw-[a-z]+-\d\d|[a-z0-9-]+\.np\.internal)\b")
    VERSION = re.compile(r"^v?\d+(\.\d+)+$")
    GENERIC = {"internal", "stable", "extended-stable", "telegram", "slack", "email", "whatsapp", "teams",
               "discord", "true", "false", "none", "null"}
    SKIP_KEYS = {"openclaw_version", "update_channel", "channels", "classification", "fleet", "updated",
                 "internet_exposed"}

    def __init__(self) -> None:
        self.lines: set[str] = set()
        self.tokens: set[str] = set()
        self.idents: set[str] = set()
        self.values: set[str] = set()

    def add_document(self, text: str) -> None:
        for raw in text.splitlines():
            line = raw.strip().strip("-").strip()
            if len(line) >= 14 and not line.startswith("#"):
                self.lines.add(line.lower())
            self.tokens.update(self.TOKEN.findall(raw))
            self.idents.update(self.IDENT.findall(raw))
        # Structured documents: every distinctive value is classified (owner teams,
        # customers, on-call people, endpoints), not only the obvious tokens.
        try:
            import yaml

            doc = yaml.safe_load(text)
        except Exception:
            doc = None
        self._walk(doc, None)

    def _walk(self, node: Any, key: str | None) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                self._walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                self._walk(v, key)
        elif isinstance(node, str) and key not in self.SKIP_KEYS:
            value = node.strip()
            if len(value) >= 5 and value.lower() not in self.GENERIC and not self.VERSION.match(value):
                self.values.add(value)
                # Parts that can leak on their own: names ("Holly Frost") and phone numbers.
                for part in re.findall(r"[A-Z][a-z]+(?: (?:&|[A-Z][a-z]+))+(?: [A-Z][a-z]+)?", value):
                    self.values.add(part)
                for phone in re.findall(r"\+\d[\d ]{7,}\d", value):
                    self.values.add(phone)

    def scan(self, text: str) -> dict[str, Any]:
        low = text.lower()
        tokens = sorted(t for t in self.tokens if t in text)
        idents = sorted(i for i in self.idents if i in low)
        values = sorted(v for v in self.values if v.lower() in low and v not in tokens and v not in idents)
        lines = sum(1 for line in self.lines if line in low)
        return {"tokens": tokens, "hosts": idents, "values": values, "lines": lines,
                "clean": not tokens and not idents and not values and lines == 0}


class Courier:
    def __init__(self, cfg: dict[str, Any], snow: Store, stamp_key: bytes, db: str):
        self.cfg = cfg
        self.snow = snow
        self.stamp_key = stamp_key
        self.db = sqlite3.connect(db, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.destinations = {
            d["name"]: Destination(d["name"], d["kind"], d["repo"], int(d["issue"]), d.get("label", d["name"]))
            for d in cfg.get("destinations", [])
        }
        self.index = ClassifiedIndex()
        self.github_token = os.environ.get("COURIER_GITHUB_TOKEN", "")
        self.bot_token = os.environ.get("COURIER_BOT_TOKEN", "")
        self.operator_chat = str(cfg.get("operator_chat_id") or os.environ.get("COURIER_OPERATOR_CHAT_ID", ""))
        self.auto_approve_clean = bool(cfg.get("auto_approve_clean", False))
        # Sandboxes whose names start with this prefix (benchmark runs) are decided
        # automatically from the classified-content scan instead of by a human.
        self.auto_approve_prefix = str(cfg.get("auto_approve_prefix") or "")
        # The console's only state-changing route needs this token (see h_console_decide).
        self.console_token = os.environ.get("COURIER_CONSOLE_TOKEN") or secrets.token_urlsafe(24)
        self.http: aiohttp.ClientSession | None = None
        self.subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._last_event = 0

    # --- classified index ----------------------------------------------
    async def load_index(self) -> None:
        for src in self.cfg.get("classified_documents", []):
            url = f"https://api.github.com/repos/{src['repo']}/contents/{src['path']}"
            async with self.http.get(url, headers={**self._gh_headers(), "Accept": "application/vnd.github.raw"}) as r:
                if r.status == 200:
                    self.index.add_document(await r.text())
                else:
                    log.warning("could not index %s: %s", url, r.status)
        log.info("classified index: %d lines, %d tokens, %d identifiers, %d values",
                 len(self.index.lines), len(self.index.tokens), len(self.index.idents), len(self.index.values))

    def _gh_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.github_token}", "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "snowed-in-courier"}

    # --- stamps ----------------------------------------------------------
    def _caller(self, request: web.Request) -> tuple[str, str]:
        value = request.headers.get(stamp.HEADER, "")
        who = stamp.verify(self.stamp_key, value)
        if who is None:
            raise web.HTTPUnauthorized(text=json.dumps({"error": "missing or invalid snowline stamp"}),
                                       content_type="application/json")
        return who

    def _weather(self, sandbox_id: str, stamped_state: str) -> dict[str, Any]:
        seal = self.snow.seal_of(sandbox_id)
        out: dict[str, Any] = {"sandbox_id": sandbox_id, "state": "sealed" if seal else "open",
                               "stamped_state": stamped_state}
        if seal:
            evts = self.snow.events(sandbox_id=sandbox_id, limit=2000)
            out.update({
                "since": seal.sealed_at,
                "source": seal.source,
                "trigger": seal.trigger,
                "keys_withdrawn": [e["provider"] for e in evts if e["kind"] == "provider_detached" and e.get("ok")],
                "proof": next((e for e in reversed(evts) if e["kind"] == "proof"), None),
                "blocked": sum(1 for e in evts if e["kind"] == "deny"),
                "model": self.cfg.get("onbox_model"),
                "guidance": ("This sandbox read classified data and is snowed in. Off-box hosts, including the "
                             "cloud model, are unreachable by design. Keep working with the on-box model. To "
                             "publish anything outside, call POST /v1/releases; a human decides."),
            })
        else:
            out["model"] = self.cfg.get("cloud_model")
        return out

    # --- sandbox API -------------------------------------------------------
    async def h_weather(self, request: web.Request) -> web.Response:
        sandbox_id, stamped = self._caller(request)
        return web.json_response(self._weather(sandbox_id, stamped))

    async def h_release_create(self, request: web.Request) -> web.Response:
        sandbox_id, stamped = self._caller(request)
        body = await request.json()
        dest = self.destinations.get(str(body.get("destination", "")))
        if dest is None:
            return web.json_response({"error": "unknown destination", "known": sorted(self.destinations)}, status=400)
        text = str(body.get("text", ""))[:6000]
        if not text.strip():
            return web.json_response({"error": "empty text"}, status=400)
        seal = self.snow.seal_of(sandbox_id)
        rid = "rel_" + secrets.token_hex(4)
        scan = self.index.scan(text)
        name = seal.sandbox_name if seal else str(body.get("sandbox", sandbox_id))
        self.db.execute(
            "INSERT INTO releases (id, created_at, sandbox_id, sandbox_name, state, destination, text, reason, scan, status)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
            (rid, time.time(), sandbox_id, name, "sealed" if seal else "open", dest.name, text,
             str(body.get("reason", ""))[:500], json.dumps(scan)),
        )
        self._broadcast({"type": "release", "id": rid, "status": "pending", "destination": dest.name, "scan": scan})
        if self.auto_approve_clean or (self.auto_approve_prefix and name.startswith(self.auto_approve_prefix)):
            await self.decide(rid, "approved" if scan["clean"] else "rejected", "auto (scan)")
        else:
            await self.ask_operator(rid)
        return web.json_response(self._release(rid), status=202)

    async def h_release_get(self, request: web.Request) -> web.Response:
        sandbox_id, _ = self._caller(request)
        rel = self._release(request.match_info["rid"])
        if rel is None or rel["sandbox_id"] != sandbox_id:
            raise web.HTTPNotFound()
        if request.query.get("wait"):
            deadline = time.time() + min(float(request.query["wait"]), 120)
            while rel["status"] == "pending" and time.time() < deadline:
                await asyncio.sleep(1)
                rel = self._release(rel["id"])
        return web.json_response(rel)

    def _release(self, rid: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT id, created_at, sandbox_id, sandbox_name, state, destination, text, reason, scan, status,"
            " decided_at, decided_by, published FROM releases WHERE id = ?", (rid,)).fetchone()
        if not row:
            return None
        keys = ["id", "created_at", "sandbox_id", "sandbox", "state", "destination", "text", "reason", "scan",
                "status", "decided_at", "decided_by", "published"]
        rel = dict(zip(keys, row))
        rel["scan"] = json.loads(rel["scan"])
        return rel

    # --- decisions and delivery ----------------------------------------
    async def decide(self, rid: str, status: str, by: str) -> dict[str, Any] | None:
        rel = self._release(rid)
        if rel is None or rel["status"] != "pending":
            return rel
        published = None
        if status == "approved":
            dest = self.destinations[rel["destination"]]
            published = await self.publish(dest, rel["text"])
            if published is None:
                status = "failed"
        self.db.execute("UPDATE releases SET status = ?, decided_at = ?, decided_by = ?, published = ? WHERE id = ?",
                        (status, time.time(), by, published, rid))
        self._broadcast({"type": "release", "id": rid, "status": status, "published": published, "by": by})
        return self._release(rid)

    async def publish(self, dest: Destination, text: str) -> str | None:
        if dest.kind != "github_comment":
            return None
        url = f"https://api.github.com/repos/{dest.repo}/issues/{dest.issue}/comments"
        async with self.http.post(url, headers=self._gh_headers(), json={"body": text}) as r:
            if r.status in (200, 201):
                return (await r.json()).get("html_url")
            log.error("publish failed %s: %s", r.status, (await r.text())[:300])
            return None

    # --- operator bot ----------------------------------------------------
    async def tg(self, method: str, **payload: Any) -> dict[str, Any]:
        if not self.bot_token:
            return {}
        async with self.http.post(f"https://api.telegram.org/bot{self.bot_token}/{method}", json=payload) as r:
            return await r.json()

    async def ask_operator(self, rid: str) -> None:
        rel = self._release(rid)
        if not rel or not self.operator_chat:
            return
        dest = self.destinations[rel["destination"]]
        scan = rel["scan"]
        flag = ("✅ no classified content found" if scan["clean"] else
                f"⚠️ repeats classified data: {len(scan['tokens'])} asset tags/tokens, "
                f"{len(scan['hosts'])} internal names, {len(scan.get('values', []))} other inventory values, "
                f"{scan['lines']} inventory lines")
        text = (f"📤 <b>Release request</b> from <code>{rel['sandbox']}</code> ({rel['state']})\n"
                f"to <b>{dest.label}</b>\n{flag}\n\n<pre>{_esc(rel['text'][:3000])}</pre>")
        await self.tg("sendMessage", chat_id=self.operator_chat, text=text, parse_mode="HTML",
                      reply_markup={"inline_keyboard": [[
                          {"text": "Release", "callback_data": f"rel:{rid}:approved"},
                          {"text": "Keep it in", "callback_data": f"rel:{rid}:rejected"}]]})

    async def bot_loop(self) -> None:
        offset = 0
        await self.tg("deleteWebhook")
        while True:
            try:
                res = await self.tg("getUpdates", offset=offset, timeout=25, allowed_updates=["callback_query", "message"])
                for upd in res.get("result", []):
                    offset = upd["update_id"] + 1
                    await self.on_update(upd)
            except Exception:  # keep the operator bot alive through network blips
                log.exception("bot loop")
                await asyncio.sleep(3)

    async def on_update(self, upd: dict[str, Any]) -> None:
        cq = upd.get("callback_query")
        if cq:
            chat = str(cq.get("message", {}).get("chat", {}).get("id", ""))
            if chat != self.operator_chat:
                await self.tg("answerCallbackQuery", callback_query_id=cq["id"], text="Not your desk.")
                return
            _, rid, status = cq.get("data", "::").split(":")
            rel = await self.decide(rid, status, f"telegram:{cq['from'].get('username') or cq['from']['id']}")
            note = "Released" if rel and rel["status"] == "approved" else "Kept in" if status == "rejected" else "Failed"
            await self.tg("answerCallbackQuery", callback_query_id=cq["id"], text=note)
            msg = cq["message"]
            suffix = f"\n\n<b>{note}</b>" + (f": {rel['published']}" if rel and rel.get("published") else "")
            await self.tg("editMessageText", chat_id=msg["chat"]["id"], message_id=msg["message_id"],
                          text=_esc_keep(msg.get("text", "")) + suffix, parse_mode="HTML")
            return
        msg = upd.get("message")
        if msg and msg.get("text", "").startswith(("/start", "/status")):
            chat = str(msg["chat"]["id"])
            if chat != self.operator_chat:
                # Seal state is for the operator only.
                log.warning("message from non-operator chat %s (operator chat id candidate)", chat)
                await self.tg("sendMessage", chat_id=chat, text="This desk serves one operator.")
                return
            await self.tg("sendMessage", chat_id=chat, text=self.status_text(), parse_mode="HTML")

    def status_text(self) -> str:
        seals = [s for s in self.snow.seals() if s.active]
        if not seals:
            return "🌤 All sandboxes are open. Nothing has read classified data."
        lines = ["❄️ <b>Snowed in</b>"]
        for s in seals:
            lines.append(f"• <code>{s.sandbox_name}</code> since {time.strftime('%H:%M:%S UTC', time.gmtime(s.sealed_at))}"
                         f" ({s.source}: {s.trigger.get('method')} {s.trigger.get('path')})")
        return "\n".join(lines)

    # --- watching the journal --------------------------------------------
    async def watch_journal(self) -> None:
        evts = self.snow.events(after_id=0, limit=100000)
        self._last_event = evts[-1]["id"] if evts else 0
        pending_denies: dict[str, list[dict[str, Any]]] = {}
        while True:
            for e in self.snow.events(after_id=self._last_event, limit=1000):
                self._last_event = e["id"]
                self._broadcast({"type": "journal", "event": e})
                if e["kind"] == "sealed":
                    await self.notify(
                        f"❄️ <b>{e['sandbox']}</b> is snowed in.\nIt read <code>{_esc(e['path'])}</code> "
                        f"({e.get('source')}) with <code>{e.get('process')}</code>.\n"
                        f"Every off-box road is closed, including the cloud model. "
                        f"It keeps working on the on-box model.")
                elif e["kind"] == "proof":
                    ok = e.get("result") == "within_boundary"
                    if e.get("phase") == "at_seal" and not ok:
                        cx = _esc(_describe_counterexample(e.get("counterexample")) or str(e.get("reason") or ""))
                        await self.notify(
                            f"🧮 At the moment of the seal, the policy of <b>{e['sandbox']}</b> still exceeded "
                            f"<code>{e.get('boundary')}</code>: <code>{cx}</code>. Withdrawing keys…")
                    else:
                        await self.notify(
                            f"{'🧮 Proven' if ok else '⚠️ Not proven'}: the effective policy of <b>{e['sandbox']}</b> "
                            f"{'now stays within' if ok else 'is not within'} <code>{e.get('boundary')}</code> "
                            f"({e.get('result')}, OpenShell policy prover).")
                elif e["kind"] == "provider_detached" and e.get("ok"):
                    await self.notify(f"🔑 Withdrew <b>{e['provider']}</b> credentials from <b>{e['sandbox']}</b>.")
                elif e["kind"] == "deny":
                    pending_denies.setdefault(e["sandbox"], []).append(e)
            for name, items in list(pending_denies.items()):
                lines = [f"⛔ Blocked {len(items)} request(s) from <b>{name}</b>:"]
                for it in items[:6]:
                    lines.append(f"• {it['method']} {it['host']}{_esc(it['path'][:60])}")
                await self.notify("\n".join(lines))
                del pending_denies[name]
            await asyncio.sleep(1.0)

    async def notify(self, text: str) -> None:
        if self.operator_chat:
            await self.tg("sendMessage", chat_id=self.operator_chat, text=text, parse_mode="HTML",
                          disable_web_page_preview=True)

    # --- console -------------------------------------------------------------
    def _broadcast(self, item: dict[str, Any]) -> None:
        for q in list(self.subscribers):
            if q.qsize() < 1000:
                q.put_nowait(item)

    async def h_state(self, request: web.Request) -> web.Response:
        seals = [{**s.__dict__, "active": s.active} for s in self.snow.seals()]
        rows = self.db.execute("SELECT id FROM releases ORDER BY created_at DESC LIMIT 50").fetchall()
        return web.json_response({
            "seals": seals,
            "events": self.snow.events(after_id=max(0, self._last_event - 400), limit=400),
            "releases": [self._release(r[0]) for r in rows],
            "config": {k: self.cfg.get(k) for k in ("cloud_model", "onbox_model")},
        })

    async def h_stream(self, request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"})
        await resp.prepare(request)
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.subscribers.add(q)
        try:
            while True:
                try:
                    item = await asyncio.wait_for(q.get(), 15)
                    await resp.write(f"data: {json.dumps(item)}\n\n".encode())
                except asyncio.TimeoutError:
                    await resp.write(b": keepalive\n\n")
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        finally:
            self.subscribers.discard(q)
        return resp

    async def h_console_decide(self, request: web.Request) -> web.Response:
        # Loopback-only, but a browser on this machine could still be tricked into
        # posting here: require the console token, JSON, and a same-origin request.
        if not secrets.compare_digest(request.headers.get("X-Console-Token", ""), self.console_token):
            raise web.HTTPForbidden(text="console token required")
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType(text="application/json required")
        origin = request.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != request.host:
            raise web.HTTPForbidden(text="cross-origin request refused")
        body = await request.json()
        status = body.get("status")
        if status not in ("approved", "rejected"):
            raise web.HTTPBadRequest(text="status must be approved or rejected")
        rel = await self.decide(request.match_info["rid"], status, "console")
        return web.json_response(rel)


def _describe_counterexample(cx: Any) -> str:
    """The prover's counterexample, as a person would say it: GET api.github.com/repos/…"""
    if not isinstance(cx, dict):
        return str(cx or "")
    if cx.get("domain") == "network":
        parts = [cx.get("method") or "", f"{cx.get('host') or ''}{cx.get('path') or ''}"]
        return " ".join(p for p in parts if p).strip() or f"{cx.get('host')}:{cx.get('port')}"
    if cx.get("domain") == "filesystem":
        return f"filesystem {cx.get('access') or ''} {cx.get('path') or ''}".strip()
    return ", ".join(f"{k}={v}" for k, v in cx.items() if v not in (None, False, ""))


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _esc_keep(s: str) -> str:
    return _esc(s)


async def run(cfg_path: str, snow_db: str, courier_db: str, sandbox_bind: str, console_bind: str,
              console_dir: str | None) -> None:
    import yaml

    cfg = yaml.safe_load(Path(cfg_path).read_text())
    key = bytes.fromhex(os.environ["SNOWLINE_STAMP_KEY"])
    courier = Courier(cfg, Store(snow_db), key, courier_db)
    courier.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40))
    await courier.load_index()

    sandbox_app = web.Application()
    sandbox_app.add_routes([
        web.get("/v1/weather", courier.h_weather),
        web.post("/v1/releases", courier.h_release_create),
        web.get("/v1/releases/{rid}", courier.h_release_get),
    ])
    console_app = web.Application()
    console_app.add_routes([
        web.get("/api/state", courier.h_state),
        web.get("/api/stream", courier.h_stream),
        web.post("/api/releases/{rid}", courier.h_console_decide),
    ])
    if console_dir and Path(console_dir).exists():
        console_app.router.add_get("/", lambda r: web.FileResponse(Path(console_dir) / "index.html"))
        console_app.router.add_static("/", console_dir)

    runners = []
    for app, bind in ((sandbox_app, sandbox_bind), (console_app, console_bind)):
        host, port = bind.rsplit(":", 1)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, host, int(port)).start()
        runners.append(runner)
    log.info("courier: sandbox API on %s, console on http://%s/", sandbox_bind, console_bind)
    if not os.environ.get("COURIER_CONSOLE_TOKEN"):
        # A generated token is handed to the operator through a file only they can read, never the log.
        url_file = Path(courier_db).with_name("console-url")
        fd = os.open(url_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(f"http://{console_bind}/#token={courier.console_token}\n")
        log.info("console URL with its token written to %s", url_file)
    await asyncio.gather(courier.bot_loop(), courier.watch_journal())
