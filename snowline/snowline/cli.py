"""snowline command line: run the middleware, inspect and lift seals."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time

from .store import Store

DEFAULT_DB = os.environ.get("SNOWLINE_DB", os.path.expanduser("~/.local/state/snowline/seals.db"))


def _stamp_key() -> bytes | None:
    raw = os.environ.get("SNOWLINE_STAMP_KEY", "")
    return bytes.fromhex(raw) if raw else None


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import SealHooks, serve

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    hooks = SealHooks(
        sealed_policy_dir=args.sealed_policies,
        detach=tuple(p for p in (args.detach_on_seal or "").split(",") if p),
        boundary=args.boundary,
    )
    asyncio.run(serve(args.bind, args.db, _stamp_key(), hooks))
    return 0


def cmd_courier(args: argparse.Namespace) -> int:
    from .courier import run

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(run(args.config, args.db, args.courier_db, args.sandbox_bind, args.console_bind, args.console_dir))
    return 0


def cmd_prove(args: argparse.Namespace) -> int:
    from .server import SealHooks

    store = Store(args.db)
    hooks = SealHooks(boundary=args.boundary)
    result = asyncio.run(hooks.prove(store, args.sandbox_id or args.sandbox, args.sandbox))
    print(json.dumps(result, indent=2))
    return 0 if result.get("result") == "within_boundary" else 1


def cmd_status(args: argparse.Namespace) -> int:
    store = Store(args.db)
    seals = store.seals()
    if args.json:
        print(json.dumps([s.__dict__ for s in seals], indent=2))
        return 0
    if not seals:
        print("no sandbox has been sealed")
    for s in seals:
        state = "SEALED " if s.active else "unsealed"
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.sealed_at))
        trig = s.trigger
        print(f"{state} {s.sandbox_name} ({s.sandbox_id}) since {when} by '{s.source}': "
              f"{trig.get('method')} {trig.get('host')}{trig.get('path')}")
    return 0


def cmd_unseal(args: argparse.Namespace) -> int:
    store = Store(args.db)
    seal = store.unseal(args.sandbox_id, by=args.by)
    if not seal:
        print(f"{args.sandbox_id} is not sealed", file=sys.stderr)
        return 1
    store.record(seal.sandbox_id, seal.sandbox_name, "unsealed", {"by": args.by})
    print(f"unsealed {seal.sandbox_name} ({seal.sandbox_id}) by {args.by}")
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    store = Store(args.db)
    after = 0
    while True:
        for e in store.events(after_id=after, sandbox_id=args.sandbox_id):
            after = e["id"]
            print(json.dumps(e, sort_keys=True), flush=True)
        if not args.follow:
            return 0
        time.sleep(0.5)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="snowline", description=__doc__)
    p.add_argument("--db", default=DEFAULT_DB, help="seal store (SQLite)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the OpenShell supervisor middleware")
    s.add_argument("--bind", default="0.0.0.0:50051")
    s.add_argument("--sealed-policies", default=None,
                   help="directory of sealed policy revisions (<sandbox>.yaml or default.yaml) loaded on seal")
    s.add_argument("--detach-on-seal", default="",
                   help="comma-separated providers to detach from a sandbox when it seals")
    s.add_argument("--boundary", default=None,
                   help="boundary policy the sealed sandbox's effective policy must be proven against")
    s.set_defaults(func=cmd_serve)

    co = sub.add_parser("courier", help="run the courier (sandbox release API, operator bot, console)")
    co.add_argument("--config", required=True)
    co.add_argument("--courier-db", default=os.path.expanduser("~/.local/state/snowline/courier.db"))
    co.add_argument("--sandbox-bind", default="0.0.0.0:8790")
    co.add_argument("--console-bind", default="127.0.0.1:8791")
    co.add_argument("--console-dir", default=None)
    co.set_defaults(func=cmd_courier)

    pv = sub.add_parser("prove", help="prove a sandbox's effective policy against a boundary")
    pv.add_argument("sandbox")
    pv.add_argument("--boundary", required=True)
    pv.add_argument("--sandbox-id", default=None)
    pv.set_defaults(func=cmd_prove)

    st = sub.add_parser("status", help="list sealed sandboxes")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_status)

    u = sub.add_parser("unseal", help="lift a seal (operator action, recorded)")
    u.add_argument("sandbox_id")
    u.add_argument("--by", required=True, help="who is lifting the seal")
    u.set_defaults(func=cmd_unseal)

    ev = sub.add_parser("events", help="print the decision journal")
    ev.add_argument("--sandbox-id", default=None)
    ev.add_argument("-f", "--follow", action="store_true")
    ev.set_defaults(func=cmd_events)

    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
