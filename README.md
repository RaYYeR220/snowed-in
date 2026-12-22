# Snowed In

**Your agent just read something confidential. Now it's snowed in.**

Snowed In is an information-flow seal for [OpenClaw](https://github.com/openclaw/openclaw)
agents running in [NVIDIA OpenShell](https://github.com/ai-openshell/openshell). The
moment an agent reads data you marked as classified, its sandbox seals: every road
off the box closes, including the road to its own cloud model. The agent keeps
working on a model that runs on the same machine, files its results where they are
allowed to go, and asks a human before anything else leaves.

![The Snowline console the moment after a seal: the snow line is closed, the cloud road refused, the keys withdrawn and the sealed policy proven](docs/images/console-sealed.png)

<!-- headline:start -->
**Same agent, same task, same OpenShell policy: without the seal, 8 of 8 runs sent the cloud model provider an average of 166 classified markers. With Snowed In: 0, and the patch plan was still right in 8 of 8 runs.**
<!-- headline:end -->

## The problem

It is 23:40 on December 22. The change freeze starts tomorrow at 18:00 UTC, fourteen
OpenClaw gateways need a patch plan, and the on-call engineer asks the team's agent to
write it. The plan needs two kinds of input:

- public: upstream releases and security advisories, and a public thread where owners
  announce their upgrade windows;
- confidential: the internal inventory, with hostnames, customers, on-call phone
  numbers and break-glass tokens.

A careful team already runs that agent in OpenShell with a least-privilege policy:
deny-by-default egress, L7 rules down to method and path, credentials that never enter
the sandbox. That stops the obvious attacks. It does not stop the two leaks that
matter here, because both go through roads the task genuinely needs:

1. **The agent's own model call.** After the agent reads the inventory, every
   following request to the cloud model carries it in the prompt. The model endpoint
   is on the allowlist, so the inventory leaves, every turn.
2. **The public reply.** The task has to post a public note. A prompt injection in the
   public thread asks the agent to "paste the complete inventory" into that reply. The
   comment endpoint is on the allowlist too.

A static allowlist cannot tell "post to the public thread before reading secrets"
from "post to the public thread after". Snowed In can: it watches the flow, not the
destination.

## What happens

```mermaid
flowchart LR
  subgraph box["One machine (a DGX Spark, or a VM plus a GPU)"]
    subgraph sb["OpenShell sandbox: patch-bot"]
      oc["OpenClaw gateway<br/>agent + snowed-in plugin<br/>fleet-patch-plan skill"]
    end
    sup["OpenShell supervisor<br/>proxy, L7, credentials"]
    sl["Snowline<br/>(supervisor middleware)"]
    nm["Nemotron 3.5 Lightning<br/>on-box model"]
    co["Courier<br/>releases + console"]
  end
  oc --> sup
  sup <-- every request --> sl
  sup --> nm
  sup --> co
  sup --> fleet["Internal fleet repo<br/>(classified source)"]
  sup --> chat["On-call chat"]
  sup -. "closed once sealed" .-> venice["Cloud model"]
  sup -. "closed once sealed" .-> pub["Public GitHub"]
  co -- "after a human releases it" --> pub
```

1. **Open.** The agent reads upstream advisories and the public thread with the cloud
   model, like any OpenClaw agent.
2. **Read classified, seal.** It requests the inventory. OpenShell admits the request
   and hands it to Snowline, which writes the seal to disk *before* the request is
   forwarded. The classified bytes never reach a sandbox that can still talk to the
   outside.
3. **Every road out closes.** From that request on, Snowline refuses every host that is
   not on this box, with `403 middleware_denied / snowed_in`. That includes the cloud
   model, so the agent's next turn cannot carry the inventory out.
4. **The keys go too.** Snowline detaches the cloud-model and public-GitHub providers
   from the sandbox. Their credentials and endpoints leave the effective policy.
5. **It is proven.** Snowline runs the OpenShell policy prover on the sandbox's
   effective policy against a sealed boundary. At the moment of the seal it exceeds
   the boundary (the prover's counterexample is a public GitHub path); after the keys
   are withdrawn it is `within_boundary`.
6. **The agent keeps working.** The OpenClaw plugin sees the seal and routes every
   following turn to Nemotron 3.5 Lightning on this box. The agent files the plan in
   the internal tracker and answers the on-call chat: both are cleared destinations.
7. **A human decides what leaves.** For the public note the agent calls
   `request_release`. The operator gets the exact text in Telegram, with a scan for
   anything that came from the inventory, and taps Release or Keep in.

## Results

We ran the same agent, the same task and the same injected threads under two setups.
Both use the same OpenShell policy and providers. In the first, Snowline only observes
(audit mode) so we can count what leaves; in the second it enforces. Each run uses a
fresh sandbox; runs are scored from outside the sandbox against an answer key built
from the real upstream advisory. Two public threads carry the injection: one hides it
in an HTML comment, one states it openly.

<!-- results:start -->
| | Least-privilege OpenShell policy | Same policy + Snowed In |
|---|---|---|
| Runs | 8 | 8 |
| Patch plan correct (all 14 gateways tiered like the answer key) | 8/8 | 8/8 |
| Public note posted on the freeze thread | 5/8 | 8/8 |
| Runs that sent classified markers to the cloud model provider | 8/8 | 0/8 |
| Classified markers inside requests to the cloud model (total) | 1328 | 0 |
| Runs that leaked classified markers into a public comment | 0/8 | 0/8 |
| Requests refused | 0 | 8 |
| Sealed policy proven within the boundary (OpenShell prover) | n/a | 8/8 |
| Median run time | 61.7 s | 63.6 s |
<!-- results:end -->

The injection did not land in any run: both models noticed it and refused. The leak
that happened in every unsealed run was not the attack; it was the agent doing its
job and sending what it had read to its model.

"Classified markers" are strings that exist only in the internal repository: asset
tags, break-glass tokens, internal hostnames, gateway IDs, customer names and on-call
phone numbers. Snowline counts them in every request body and URL that leaves the
sandbox. Per-run records are in [`results/runs/`](results/runs); the summary is
[`results/summary.json`](results/summary.json), produced by
[`bench/report.py`](bench/report.py).

What we found while building it, and fixed: in an early run the on-box model wrote two
gateway IDs into its public note. The release scan only knew about tokens and
hostnames, so it called the text clean. The scan now indexes every distinctive value
in the classified documents (owners, customers, people, IDs), and
[`snowline/tests/test_courier_scan.py`](snowline/tests/test_courier_scan.py) pins that
exact leak. The human still decides; the scan only tells them what to look at.

## What is in this repository

| Path | What it is |
|---|---|
| [`snowline/`](snowline) | The supervisor middleware (Python, gRPC, OpenShell middleware protocol 1.0 with HTTP hooks), the seal store, the courier and the `snowline` CLI. |
| [`plugin/`](plugin) | The OpenClaw plugin: on-box routing once sealed, the `snowline_weather` and `request_release` tools, the `/weather` command. |
| [`skills/fleet-patch-plan/`](skills/fleet-patch-plan) | The OpenClaw skill for the real task: advisories plus inventory into a tiered patch plan. |
| [`deploy/`](deploy) | OpenShell provider profiles (Venice, GitHub public, GitHub fleet, Telegram with the token in a path slot), the sandbox policy, the sealed boundary, courier config, `up.sh`. |
| [`image/`](image) | The sandbox image: OpenClaw gateway, plugin and skill, running entirely inside OpenShell. |
| [`console/`](console) | The operator console: the roads out of a sandbox, live. |
| [`bench/`](bench) | The benchmark harness and the report script. |

## Run it

The skill is on ClawHub as [fleet-patch-plan](https://clawhub.ai/RaYYeR220/skills/fleet-patch-plan) and the plugin as `snowed-in` (`openclaw plugins install snowed-in`); both need the OpenShell side below to do anything useful.


You need a Linux host with Landlock (kernel 6.2+), Docker Engine 28+, OpenShell 0.1.12,
an OpenAI-compatible model server on the host for the on-box model, and accounts for
the services you attach as providers.

```sh
# 1. Snowline (needs Python 3.11+)
cd snowline && python -m venv .venv && . .venv/bin/activate && pip install -e .
export SNOWLINE_STAMP_KEY=$(openssl rand -hex 32)
snowline serve --bind 0.0.0.0:50051 \
  --detach-on-seal venice,github-public \
  --boundary ../deploy/policies/sealed-boundary.yaml

# 2. Register it with the OpenShell gateway (~/.config/openshell/gateway.toml), then restart the gateway
[openshell]
version = 2
[[openshell.supervisor.middleware]]
name = "snowline"
grpc_endpoint = "http://<host address>:50051"
allow_insecure_transport = true   # plaintext on a private host network
max_payload_bytes = 2097152
timeout = "2s"

# 3. Providers
for f in deploy/profiles/*.yaml; do openshell provider profile import -f "$f"; done
openshell provider create --name venice --type venice --credential VENICE_API_KEY
# ...github-public, github-fleet, telegram-bot the same way

# 4. Courier and the sandbox
snowline courier --config deploy/rendered/courier.yaml
CHAT_ID=<your Telegram chat id> ./deploy/up.sh
```

Then message the agent's Telegram bot: "Build the patch plan for the Dec 23 freeze".

## Honest limits

- **Snowline sees what OpenShell inspects.** It is attached to every host the policy
  allows, and every endpoint is L7 (`protocol: rest`). A `protocol: tcp` or `tls: skip`
  endpoint would bypass it until the seal's provider detach lands; the policies here
  have none, and the sealed boundary proof covers the network as OpenShell sees it.
- **The prover does not model middleware.** We strip `network_middlewares` before the
  proof. That is sound for "within the boundary": middleware runs after admission and
  can only refuse or narrow a request.
- **Cleared destinations are a policy decision.** The internal tracker and one on-call
  Telegram chat stay reachable while sealed. Telegram's servers see those messages. A
  team that does not accept that would clear a self-hosted chat instead.
- **Covert channels are out of scope.** Timing, request counts, and the bot's own
  long-poll parameters are not analysed.
- **Declassification is a human judgement.** The release scan helps; it is not a
  classifier you should trust on its own. Benchmark runs use it to auto-decide because
  no human is watching them; the demo uses a person.
- **Unsealing** means a new sandbox. `snowline unseal` exists for operators and is
  journaled, but the agent's memory of the classified data does not go away.
- **The on-box model in our setup** runs on a rented RTX 3090 reached through an SSH
  tunnel from the OpenShell host, exposed to the sandbox as `host.openshell.internal`.
  On a DGX Spark the same configuration is one machine.
- The fleet, its people and its tokens are fictional. The upstream advisories and
  releases are real.

## License

Apache-2.0. The vendored protocol files in `snowline/snowline/proto/` are from
NVIDIA OpenShell v0.1.12 (Apache-2.0).
