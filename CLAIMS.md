# Claims ledger

Every public statement about Snowed In, with the evidence behind it.

- **REPRODUCIBLE**: rerun the named script or test.
- **VERIFIED-LIVE**: observed on the running stack; the record is in this repository or on a public page.
- **DESIGN**: a property of the code, argued from it, not measured.
- **NOT CLAIMED**: listed so nobody reads it into the rest.

| Claim | Tier | Evidence |
|---|---|---|
| Reading a classified source seals the sandbox before that request is forwarded | DESIGN + REPRODUCIBLE | `server.py` ordering; `snowline/tests` |
| A sealed sandbox cannot reach the cloud model, public GitHub, or any other off-box host | VERIFIED-LIVE | `denied_hosts` and `sealed` in `results/runs/*.json` (snowed-in runs) |
| With the seal, zero classified markers reached the cloud model provider in our runs | VERIFIED-LIVE | `canaries_to_model` in snowed-in runs; Snowline scans each off-box request body before forwarding |
| Without the seal, the same policy let classified markers reach the cloud model provider | VERIFIED-LIVE | `canaries_to_model` in least-privilege runs (Snowline in audit mode) |
| The patch plan was correct with the seal on | REPRODUCIBLE | `plan_correct`, scored by `bench/run.py` against the answer key derived from GHSA-pw3x-g8v8-fvj2 and the 2026.12.14 / 2026.12.16 security notes |
| After the seal, the sandbox's effective policy is within the sealed boundary | VERIFIED-LIVE | `proofs` in snowed-in runs (`openshell-prover`, middleware block removed first; see README limits) |
| Credentials never enter the sandbox | DESIGN | OpenShell provider placeholders (`openshell:resolve:env:…`); OCSF logs show `bot[CREDENTIAL]` |
| The model call in progress when the seal lands is refused, not leaked | VERIFIED-LIVE | the first `deny` after `sealed` in every snowed-in run is `POST api.venice.ai/api/v1/chat/completions` |
| The release scan flags inventory values in public text | REPRODUCIBLE | `snowline/tests/test_courier_scan.py` |
| An early version of the scan missed gateway IDs and a benchmark run released two of them | VERIFIED-LIVE (pre-fix) | kept as the regression test above; the comment is on north-pole-ops#2 |

## NOT CLAIMED

- That Snowline detects data that was paraphrased or re-encoded. It does not need to: it
  blocks by flow (what was read), not by content. The marker counts are a measuring tool,
  not the enforcement.
- That covert channels (timing, request counts, Telegram long-poll parameters) are closed.
- That the agent forgets classified data after `snowline unseal`.
- That the benchmark generalises beyond this task, these two threads and these two models
  (GLM 5.3 Flash on Venice, Nemotron 3.5 Lightning 30B-A3B Q4 on an RTX 3090).

## Real vs sample

| Piece | Real or sample |
|---|---|
| OpenShell 0.1.12, OpenClaw 2026.12.17, the OpenShell policy prover | real, as released |
| OpenClaw upstream releases and security advisories | real (public GitHub) |
| Venice API (cloud model), Telegram Bot API, GitHub API | real services |
| Nemotron 3.5 Lightning on-box model | real model, on a rented GPU behind an SSH tunnel |
| The North Pole Ops fleet: gateways, people, customers, tokens | fictional sample data in a private repository |
| Injection text in the public threads | written by us, labelled as a test fixture in that repository's README |
