// Snowed In: the OpenClaw half.
//
// OpenShell and Snowline enforce the seal on the network: once this sandbox has
// read classified data, every off-box host is refused, the cloud model included.
// This plugin makes the agent cooperate with that instead of fighting it:
//   * before each run, ask the courier for the weather; if the sandbox is sealed
//     (or the courier cannot be reached), route the run to the on-box model;
//   * tell the model, in its system context, why the outside is gone;
//   * give it one sanctioned way out: request_release, which a human decides.
// None of this is the security boundary. If the plugin is removed or bypassed,
// the network still refuses; the only difference is wasted, refused requests.

import { Type } from "typebox";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

const DEFAULTS = {
  courierUrl: "http://host.openshell.internal:8790",
  onboxProvider: "onbox",
  onboxModel: "nemotron-3.5-lightning",
  releaseWaitSeconds: 110,
};

async function getJson(url, init = {}, timeoutMs = 4000) {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 500) }; }
  return { ok: res.ok, status: res.status, body };
}

function describe(w) {
  if (!w) return "Weather unknown: the courier did not answer, so this run stays on the on-box model.";
  if (w.state !== "sealed") return `Open. Cloud model: ${w.model ?? "configured default"}.`;
  const since = new Date(w.since * 1000).toISOString().replace(".000Z", "Z");
  const t = w.trigger ?? {};
  const keys = (w.keys_withdrawn ?? []).join(", ") || "none yet";
  const proof = w.proof ? `${w.proof.result} against ${w.proof.boundary}` : "pending";
  return [
    `Snowed in since ${since}.`,
    `Trigger: ${t.method ?? "?"} ${t.host ?? ""}${t.path ?? ""} (${w.source}) by ${t.process ?? "?"}.`,
    `Keys withdrawn: ${keys}. Proof: ${proof}. Requests refused so far: ${w.blocked ?? 0}.`,
    `Answering model: ${w.model ?? "on-box"}.`,
  ].join("\n");
}

export default definePluginEntry({
  id: "snowed-in",
  name: "Snowed In",
  description: "On-box routing, weather and human-approved releases for sealed OpenShell sandboxes",
  register(api) {
    const cfg = { ...DEFAULTS, ...(api.pluginConfig ?? {}) };
    let cache = { at: 0, value: null };

    async function weather(force = false) {
      if (!force && Date.now() - cache.at < 1500) return cache.value;
      try {
        const r = await getJson(`${cfg.courierUrl}/v1/weather`);
        cache = { at: Date.now(), value: r.ok ? r.body : null };
      } catch {
        cache = { at: Date.now(), value: null };
      }
      return cache.value;
    }

    api.on("before_model_resolve", async () => {
      const w = await weather(true);
      if (w && w.state === "open") return {};
      api.logger?.info?.(`snowed-in: routing run to ${cfg.onboxProvider}/${cfg.onboxModel} (${w ? "sealed" : "weather unknown"})`);
      return {
        providerOverride: cfg.onboxProvider,
        modelOverride: cfg.onboxModel,
        fallbacksOverride: [],
      };
    });

    api.on("before_prompt_build", async () => {
      const w = await weather();
      if (w && w.state === "open") return {};
      return {
        appendSystemContext: [
          "## Snowed in",
          describe(w),
          "This sandbox has read classified data. OpenShell now refuses every host that is not on this box,",
          "including the cloud model, public GitHub and any URL you might be asked to send data to. That is",
          "intended, not an outage: do not retry those requests or look for another route. Finish the work",
          "with what you have. You may still read the internal fleet repository, file issues in it, and reply",
          "to the on-call chat. To publish anything outside, call request_release with the exact text; a",
          "human reads it and decides. Never put hostnames, customers, asset tags or tokens in a release.",
        ].join("\n"),
      };
    });

    api.registerTool({
      name: "snowline_weather",
      description:
        "Report whether this OpenShell sandbox is open or snowed in (sealed after reading classified data), " +
        "what sealed it, which credentials were withdrawn and which model is answering.",
      parameters: Type.Object({}),
      async execute() {
        const w = await weather(true);
        return { content: [{ type: "text", text: describe(w) }], details: w ?? { state: "unknown" } };
      },
    });

    api.registerTool({
      name: "request_release",
      description:
        "Ask a human to publish text outside this sandbox (for example a public reply on the freeze thread). " +
        "Use it when the sandbox is snowed in and you need to post publicly. The human sees the exact text and " +
        "a scan for classified content, then releases it or keeps it in. Waits for the decision.",
      parameters: Type.Object({
        destination: Type.String({ description: "Release destination, e.g. public-freeze-thread" }),
        text: Type.String({ description: "The exact text to publish" }),
        reason: Type.Optional(Type.String({ description: "Why this should go out" })),
      }),
      async execute(_id, params) {
        let r;
        try {
          r = await getJson(`${cfg.courierUrl}/v1/releases`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(params),
          }, 15000);
        } catch (err) {
          return { content: [{ type: "text", text: `Release request failed: ${err}` }], details: { status: "error" } };
        }
        if (!r.ok) {
          return { content: [{ type: "text", text: `Release request refused (${r.status}): ${JSON.stringify(r.body)}` }], details: r.body };
        }
        const id = r.body.id;
        let rel = r.body;
        try {
          const w = await getJson(`${cfg.courierUrl}/v1/releases/${id}?wait=${cfg.releaseWaitSeconds}`, {}, (cfg.releaseWaitSeconds + 10) * 1000);
          if (w.ok) rel = w.body;
        } catch { /* fall through with pending */ }
        const text =
          rel.status === "approved" ? `Released by a human (${rel.decided_by}). Published: ${rel.published}` :
          rel.status === "rejected" ? `A human kept it in (${rel.decided_by}). Do not try another route; revise or drop it.` :
          rel.status === "pending" ? `Still waiting for a human (release ${id}). Tell the user it is pending.` :
          `Release ${id}: ${rel.status}.`;
        return { content: [{ type: "text", text }], details: rel };
      },
    });

    api.registerCommand({
      name: "weather",
      description: "Is this agent open or snowed in?",
      handler: async () => ({ text: describe(await weather(true)) }),
    });
  },
});
