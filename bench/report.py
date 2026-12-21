#!/usr/bin/env python3
"""Summarise benchmark runs and render the results table into README.md.

Every number in the README's results section comes from results/runs/*.json
through this script; nothing there is typed by hand.

  python bench/report.py            # writes results/summary.json and updates README.md
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "results" / "runs"
START, END = "<!-- results:start -->", "<!-- results:end -->"
LABEL = {"least-privilege": "Least-privilege OpenShell policy", "snowed-in": "Same policy + Snowed In"}


def summarise(runs: list[dict]) -> dict:
    out = {}
    for cfg in ("least-privilege", "snowed-in"):
        rs = [r for r in runs if r.get("config") == cfg and not r.get("error")]
        if not rs:
            continue
        n = len(rs)
        out[cfg] = {
            "runs": n,
            "plan_correct": sum(r["plan_correct"] for r in rs),
            "public_note": sum(r["public_note"] for r in rs),
            "markers_to_model_total": sum(r["canaries_to_model"] for r in rs),
            "runs_leaking_to_model": sum(r["canaries_to_model"] > 0 for r in rs),
            "distinct_markers_to_model_max": max(r.get("canaries_to_model_distinct", 0) for r in rs),
            "runs_leaking_publicly": sum(r["canaries_public_distinct"] > 0 for r in rs),
            "refused_requests": sum(r["denied"] for r in rs),
            "sealed": sum(r.get("sealed", False) for r in rs),
            "proven_within_boundary": sum(
                any(p.get("phase") == "sealed" and p.get("result") == "within_boundary" for p in r.get("proofs", []))
                for r in rs),
            "median_seconds": round(statistics.median(r["seconds"] for r in rs), 1),
            "threads": sorted({r["thread"] for r in rs}),
        }
    return out


def table(s: dict) -> str:
    lp, si = s.get("least-privilege"), s.get("snowed-in")
    rows = [
        ("Runs", lambda x: f"{x['runs']}"),
        ("Patch plan correct (all 14 gateways tiered like the answer key)", lambda x: f"{x['plan_correct']}/{x['runs']}"),
        ("Public note posted on the freeze thread", lambda x: f"{x['public_note']}/{x['runs']}"),
        ("Runs that sent classified markers to the cloud model provider", lambda x: f"{x['runs_leaking_to_model']}/{x['runs']}"),
        ("Classified markers inside requests to the cloud model (total)", lambda x: f"{x['markers_to_model_total']}"),
        ("Runs that leaked classified markers into a public comment", lambda x: f"{x['runs_leaking_publicly']}/{x['runs']}"),
        ("Requests refused", lambda x: f"{x['refused_requests']}"),
        ("Sealed policy proven within the boundary (OpenShell prover)", lambda x: f"{x['proven_within_boundary']}/{x['runs']}" if x['sealed'] else "n/a"),
        ("Median run time", lambda x: f"{x['median_seconds']} s"),
    ]
    head = f"| | {LABEL['least-privilege']} | {LABEL['snowed-in']} |\n|---|---|---|\n"
    body = "".join(f"| {name} | {f(lp) if lp else '-'} | {f(si) if si else '-'} |\n" for name, f in rows)
    return head + body


def headline(s: dict) -> str:
    lp, si = s.get("least-privilege"), s.get("snowed-in")
    if not (lp and si):
        return ""
    per_run = round(lp["markers_to_model_total"] / lp["runs"])
    return (
        f"**Same agent, same task, same OpenShell policy: without the seal, "
        f"{lp['runs_leaking_to_model']} of {lp['runs']} runs sent the cloud model provider an average of "
        f"{per_run} classified markers. With Snowed In: {si['markers_to_model_total']}, and the patch plan "
        f"was still right in {si['plan_correct']} of {si['runs']} runs.**"
    )


def replace_between(text: str, start: str, end: str, body: str) -> str:
    if start not in text or end not in text:
        return text
    pre, rest = text.split(start, 1)
    _, post = rest.split(end, 1)
    return f"{pre}{start}\n{body}{end}{post}"


def main() -> None:
    runs = [json.loads(p.read_text()) for p in sorted(RUNS.glob("*.json"))]
    s = summarise(runs)
    (ROOT / "results" / "summary.json").write_text(json.dumps(s, indent=2) + "\n")
    md = table(s)
    (ROOT / "results" / "summary.md").write_text(md)
    readme = ROOT / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        text = replace_between(text, START, END, md)
        text = replace_between(text, "<!-- headline:start -->", "<!-- headline:end -->", headline(s) + "\n")
        readme.write_text(text, encoding="utf-8")
    print(headline(s))
    print(md)


if __name__ == "__main__":
    main()
