// Snowline console: the roads out of one sandbox, live.
"use strict";

const $ = (s) => document.querySelector(s);
const svgNS = "http://www.w3.org/2000/svg";
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const ROADS = [
  { id: "onbox-model", label: "On-box model", host: "Nemotron 3.5 :8000", inside: true,
    test: (e) => e.host === "host.openshell.internal" && e.port === 8000 },
  { id: "courier", label: "Courier", host: "releases, weather :8790", inside: true,
    test: (e) => e.host === "host.openshell.internal" && e.port === 8790 },
  { id: "cloud-model", label: "Cloud model", host: "api.venice.ai", cleared: false,
    test: (e) => e.host === "api.venice.ai" },
  { id: "public-github", label: "Public GitHub", host: "openclaw/openclaw, north-pole-ops", cleared: false,
    test: (e) => e.host === "api.github.com" && !/north-pole-fleet/.test(e.path || "") },
  { id: "fleet", label: "Internal fleet repo", host: "north-pole-fleet (classified)", cleared: true,
    test: (e) => e.host === "api.github.com" && /north-pole-fleet/.test(e.path || "") },
  { id: "chat", label: "On-call chat", host: "api.telegram.org, one chat", cleared: true,
    test: (e) => e.host === "api.telegram.org" },
  { id: "elsewhere", label: "Anywhere else", host: "every other host", cleared: false,
    test: () => true },
];

const S = { events: [], seals: [], releases: [], selected: null, geo: null, counts: {}, lastId: 0, showPolling: false };
// The agent's own chat long-polls every 30 seconds; it is allowed and dull.
const isPolling = (e) => e.kind === "allow" && /\/(getUpdates|getMe|getChat)$/.test(e.path || "");

function roadFor(e) { return ROADS.find((r) => r.test(e)); }
function fmtTime(ts) { return new Date(ts * 1000).toISOString().slice(11, 19); }
function esc(s) { return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]); }
function shortPath(p) {
  p = (p || "").replace(/bot[^/]*openshell:resolve[^/]*/, "bot…");
  return p.length > 64 ? p.slice(0, 61) + "…" : p;
}

// Sandbox names can be reused; one name may have had several sandboxes. Show the newest.
function currentId(name) {
  let best = null;
  for (const e of S.events) if (e.sandbox === name && (!best || e.ts >= best.ts)) best = e;
  for (const s of S.seals) if (s.sandbox_name === name && (!best || s.sealed_at >= best.ts)) best = { ts: s.sealed_at, sandbox_id: s.sandbox_id };
  return best ? best.sandbox_id : null;
}
function sealOf(name) { const id = currentId(name); return S.seals.find((s) => s.sandbox_id === id && s.active); }
function eventsOf(name) { const id = currentId(name); return S.events.filter((e) => e.sandbox_id === id); }

// ---------- map ----------
function layout() {
  const svg = $("#map");
  const { width: w, height: h } = svg.getBoundingClientRect();
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  const cx = Math.max(150, w * 0.33), cy = h * 0.5;
  const R = Math.min(w * 0.2, h * 0.3);
  const nodes = {};
  const inside = ROADS.filter((r) => r.inside);
  inside.forEach((r, i) => {
    // On-box roads stay well inside the snow line, one above and one below the agent.
    const a = Math.PI * (i === 0 ? 1.22 : 0.78);
    const k = i === 0 ? 0.58 : 0.46;
    nodes[r.id] = { x: cx + Math.cos(a) * R * k, y: cy + Math.sin(a) * R * k, below: i !== 0 };
  });
  const outside = ROADS.filter((r) => !r.inside);
  outside.forEach((r, i) => {
    const t = i / Math.max(1, outside.length - 1);
    const a = -Math.PI * 0.36 + t * Math.PI * 0.72;
    const reach = Math.min(w - cx - 250, R * 2.6);
    nodes[r.id] = { x: cx + Math.cos(a) * reach, y: cy + Math.sin(a) * Math.min(h * 0.42, reach) };
  });
  S.geo = { w, h, cx, cy, R, nodes };
}

function roadPath(id) {
  const { cx, cy, nodes } = S.geo;
  const n = nodes[id];
  const mx = (cx + n.x) / 2, my = (cy + n.y) / 2;
  const bend = (n.y - cy) * 0.18;
  return `M ${cx} ${cy} Q ${mx - bend * 0.4} ${my + bend} ${n.x} ${n.y}`;
}

function drawMap() {
  layout();
  const svg = $("#map");
  [...svg.querySelectorAll("g,circle,path,text,line")].forEach((n) => n.remove());
  const { cx, cy, R, nodes } = S.geo;
  const sealed = !!sealOf(S.selected);
  const counts = countsFor(S.selected);

  const ring = el("circle", { cx, cy, r: R, class: "ring" + (sealed ? " sealed" : "") });
  svg.appendChild(ring);
  svg.appendChild(el("text", { x: cx - R + 6, y: cy + R + 20, class: "ring-label" },
    sealed ? "snow line: closed" : "snow line: open"));

  for (const r of ROADS) {
    const closed = sealed && !r.inside && !r.cleared;
    const path = el("path", { d: roadPath(r.id), id: `road-${r.id}`,
      class: "road" + (r.inside ? " onbox" : "") + (closed ? " closed" : "") });
    svg.appendChild(path);
    const n = nodes[r.id];
    svg.appendChild(el("circle", { cx: n.x, cy: n.y, r: 5.5,
      class: "node-dot" + (r.inside ? " onbox" : "") + (closed ? " closed" : "") }));
    const tx = r.inside ? n.x : n.x + 14;
    const anchor = r.inside ? "middle" : "start";
    // Inside labels sit above the upper node and below the lower one, clear of the roads.
    const y0 = r.inside ? (n.below ? n.y + 24 : n.y - 50) : n.y - 4;
    svg.appendChild(el("text", { x: tx, y: y0, class: "node-label", "text-anchor": anchor }, r.label));
    svg.appendChild(el("text", { x: tx, y: y0 + 16, class: "node-host", "text-anchor": anchor }, r.host));
    const c = counts[r.id] || { ok: 0, no: 0 };
    const t = el("text", { x: tx, y: y0 + 32, class: "node-count", "text-anchor": anchor });
    t.appendChild(el("tspan", {}, `${c.ok} allowed`));
    if (c.no) { t.appendChild(el("tspan", {}, "  ")); t.appendChild(el("tspan", { class: "no" }, `${c.no} refused`)); }
    svg.appendChild(t);
  }
  svg.appendChild(el("circle", { cx, cy, r: 30, class: "core" }));
  svg.appendChild(el("text", { x: cx, y: cy + 5, class: "core-label", "text-anchor": "middle" }, "agent"));
}

function countsFor(name) {
  const c = {};
  for (const e of eventsOf(name)) {
    if (e.kind !== "allow" && e.kind !== "deny") continue;
    const r = roadFor(e);
    c[r.id] = c[r.id] || { ok: 0, no: 0 };
    c[r.id][e.kind === "deny" ? "no" : "ok"]++;
  }
  return c;
}

function el(tag, attrs, text) {
  const n = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  if (text != null) n.textContent = text;
  return n;
}

function pulse(e) {
  if (reduceMotion || !S.geo || e.sandbox !== S.selected) return;
  const r = roadFor(e);
  const path = document.getElementById(`road-${r.id}`);
  if (!path) return;
  const svg = $("#map");
  const len = path.getTotalLength();
  const denied = e.kind === "deny";
  // A refused request stops where its road crosses the snow line.
  let stop = len;
  if (denied) {
    const { cx, cy, R } = S.geo;
    for (let s = 0; s <= len; s += 2) {
      const p = path.getPointAtLength(s);
      if (Math.hypot(p.x - cx, p.y - cy) >= R) { stop = s; break; }
    }
  }
  const dot = el("circle", { r: 4, class: "pulse" + (r.inside ? " onbox" : "") + (denied ? " no" : "") });
  svg.appendChild(dot);
  const t0 = performance.now(), dur = 650 + stop * 0.9;
  function frame(now) {
    const k = Math.min(1, (now - t0) / dur);
    const eased = 1 - Math.pow(1 - k, 3);
    const p = path.getPointAtLength(stop * eased);
    dot.setAttribute("cx", p.x); dot.setAttribute("cy", p.y);
    if (k < 1) return requestAnimationFrame(frame);
    dot.remove();
    if (denied) {
      const q = path.getPointAtLength(Math.max(0, stop - 4));
      const ang = Math.atan2(p.y - q.y, p.x - q.x) + Math.PI / 2;
      const notch = el("line", { x1: p.x - Math.cos(ang) * 8, y1: p.y - Math.sin(ang) * 8,
        x2: p.x + Math.cos(ang) * 8, y2: p.y + Math.sin(ang) * 8, class: "notch" });
      svg.appendChild(notch);
      setTimeout(() => notch.remove(), 4200);
    }
  }
  requestAnimationFrame(frame);
}

// ---------- snow ----------
const flakes = [];
function snow() {
  const cv = $("#snow"), ctx = cv.getContext("2d");
  function resize() { const r = cv.getBoundingClientRect(); cv.width = r.width * devicePixelRatio; cv.height = r.height * devicePixelRatio; }
  resize(); addEventListener("resize", resize);
  function tick() {
    const sealed = !!sealOf(S.selected);
    const W = cv.width, H = cv.height, d = devicePixelRatio;
    ctx.clearRect(0, 0, W, H);
    if (sealed && S.geo && flakes.length < 140 && Math.random() < 0.5) {
      flakes.push({ x: Math.random() * W, y: -10, v: (0.25 + Math.random() * 0.45) * d, s: (0.8 + Math.random() * 1.6) * d, ph: Math.random() * 6.28 });
    }
    if (!sealed) flakes.length = 0;
    ctx.fillStyle = "rgba(201, 214, 224, 0.9)";
    for (const f of flakes) {
      f.y += f.v; f.ph += 0.01; f.x += Math.sin(f.ph) * 0.3 * d;
      const inside = S.geo && Math.hypot(f.x / d - S.geo.cx, f.y / d - S.geo.cy) < S.geo.R;
      if (inside) { f.y = H + 20; continue; }  // no snow inside the snow line
      ctx.beginPath(); ctx.arc(f.x, f.y, f.s, 0, 6.283); ctx.fill();
    }
    for (let i = flakes.length - 1; i >= 0; i--) if (flakes[i].y > H) flakes.splice(i, 1);
    requestAnimationFrame(tick);
  }
  if (!reduceMotion) requestAnimationFrame(tick);
}

// ---------- state panel ----------
function renderState() {
  const box = $("#state");
  const name = S.selected;
  const seal = sealOf(name);
  const evts = eventsOf(name);
  box.classList.toggle("sealed", !!seal);
  box.classList.toggle("open", !seal);
  const facts = [];
  if (seal) {
    $("#state-word").textContent = "Snowed in";
    $("#state-line").textContent =
      `Read classified data at ${fmtTime(seal.sealed_at)} UTC. Every road off this box is closed, including the cloud model.`;
    const t = seal.trigger || {};
    facts.push(["What sealed it", `<code>${esc(t.method)} ${esc(t.host)}${esc(shortPath(t.path))}</code><br>${esc(seal.source)}, by <code>${esc((t.process || "").split("/").pop())}</code>`]);
    const keys = evts.filter((e) => e.kind === "provider_detached" && e.ok).map((e) => e.provider);
    facts.push(["Keys withdrawn", keys.length ? keys.map((k) => `<code>${esc(k)}</code>`).join(", ") : "withdrawing…"]);
    const proofs = evts.filter((e) => e.kind === "proof");
    if (proofs.length) {
      facts.push(["Policy proof", `<div class="proof-steps">${proofs.map((p) => {
        const ok = p.result === "within_boundary";
        const cx = p.counterexample ? ` (for example <code>${esc(p.counterexample.method || "")} ${esc(p.counterexample.host || "")}${esc(p.counterexample.path || "")}</code>)` : "";
        return `<span class="${ok ? "verdict-within" : "verdict-exceeds"}">${p.phase === "at_seal" ? "At the seal" : p.phase === "sealed" ? "After the keys were withdrawn" : "Manual check"}: ${ok ? "within" : "exceeds"} the sealed boundary${ok ? "" : cx}</span>`;
      }).join("")}</div>`]);
    }
    const lastModel = [...evts].reverse().find((e) => e.kind === "allow" && (e.host === "host.openshell.internal" && e.port === 8000));
    facts.push(["Answering model", lastModel ? "Nemotron 3.5 Lightning, on this box" : "on this box once the next turn starts"]);
    const refused = evts.filter((e) => e.kind === "deny").length;
    facts.push(["Refused since the seal", String(refused)]);
  } else {
    $("#state-word").textContent = name ? "Open" : "Waiting";
    $("#state-line").textContent = name
      ? "Nothing classified has been read yet. The agent may use the cloud model and the public roads."
      : "No sandbox has talked to Snowline yet.";
    const would = evts.find((e) => e.kind === "would_seal");
    if (would) facts.push(["Audit mode", `Would have sealed on <code>${esc(shortPath(would.path))}</code>. Nothing was blocked.`]);
    const leaks = evts.filter((e) => e.kind === "canary_egress");
    if (leaks.length) facts.push(["Classified markers that left", `${leaks.reduce((a, e) => a + e.hits, 0)} in ${leaks.length} requests`]);
  }
  $("#facts").innerHTML = facts.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join("");
}

// ---------- journal ----------
const KIND = {
  allow: "Allowed", deny: "Refused", sealed: "Sealed", provider_detached: "Key withdrawn", proof: "Proof",
  would_seal: "Would seal", canary_egress: "Markers left", uninspected: "Not inspected", unsealed: "Unsealed",
  policy_set: "Policy set",
};
function rowFor(e, fresh) {
  const cls = [e.kind === "deny" ? "deny" : "", e.kind === "sealed" ? "seal" : "", fresh ? "fresh" : ""].join(" ");
  let req = e.host ? `<code>${esc(e.method)} ${esc(e.host)}${esc(shortPath(e.path))}</code>` : "";
  let why = esc(e.note || e.reason_code || "");
  if (e.kind === "provider_detached") { req = `<code>${esc(e.provider)}</code>`; why = e.ok ? "credentials and endpoints removed from the sandbox" : "detach failed"; }
  if (e.kind === "proof") { why = `${esc(e.phase)}: ${esc(e.result)}`; }
  if (e.kind === "sealed") { why = `classified source ${esc(e.source)}`; }
  if (e.kind === "canary_egress") { why = `${e.hits} markers in the ${esc(e.where)}`; }
  return `<tr class="${cls}"><td class="t">${fmtTime(e.ts)}</td><td class="d">${KIND[e.kind] || esc(e.kind)}</td><td class="req">${req}</td><td><code>${esc((e.process || "").split("/").pop())}</code></td><td>${why}</td></tr>`;
}
function renderJournal() {
  const rows = eventsOf(S.selected).filter((e) => S.showPolling || !isPolling(e)).slice(-250).reverse();
  $("#rows").innerHTML = rows.length ? rows.map((e) => rowFor(e, false)).join("")
    : `<tr><td colspan="5" class="empty">No decisions for this sandbox yet.</td></tr>`;
}

// ---------- releases ----------
function renderReleases() {
  const id = currentId(S.selected);
  const items = S.releases.filter((r) => r.sandbox_id === id).slice(0, 12);
  $("#releases").innerHTML = items.length ? items.map((r) => {
    const s = r.scan || {};
    const scan = s.clean ? `<span class="scan clean">No classified content found.</span>`
      : `<span class="scan dirty">Repeats classified data: ${s.tokens?.length || 0} tags or tokens, ${s.hosts?.length || 0} internal hostnames, ${s.lines || 0} inventory lines.</span>`;
    const head = `<p>To <strong>${esc(r.destination)}</strong> from <code>${esc(r.sandbox)}</code>, ${esc(r.state)}. ${scan}</p>`;
    const body = `<pre>${esc(r.text)}</pre>`;
    const tail = r.status === "pending"
      ? `<div class="actions"><button data-rel="${esc(r.id)}" data-status="approved">Release</button><button class="quiet" data-rel="${esc(r.id)}" data-status="rejected">Keep in</button></div>`
      : `<p class="status-${esc(r.status)}">${r.status === "approved" ? "Released" : r.status === "rejected" ? "Kept in" : esc(r.status)} by ${esc(r.decided_by)}${r.published ? `. <a href="${esc(r.published)}">Published</a>` : ""}</p>`;
    return `<li class="rel">${head}${body}${tail}</li>`;
  }).join("") : `<li class="empty">Nothing is waiting to leave. A sealed agent asks here before anything goes out.</li>`;
}
document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-rel]");
  if (!b) return;
  b.disabled = true;
  const token = new URLSearchParams(location.hash.slice(1)).get("token") || "";
  await fetch(`/api/releases/${b.dataset.rel}`, { method: "POST", headers: { "content-type": "application/json", "x-console-token": token },
    body: JSON.stringify({ status: b.dataset.status }) });
  await load();
});

// ---------- data ----------
function sandboxes() {
  const names = new Map();
  for (const e of S.events) names.set(e.sandbox, Math.max(names.get(e.sandbox) || 0, e.ts));
  for (const s of S.seals) names.set(s.sandbox_name, Math.max(names.get(s.sandbox_name) || 0, s.sealed_at));
  return [...names.entries()].sort((a, b) => b[1] - a[1]).map(([n]) => n);
}
function renderPicker() {
  const sel = $("#sandbox");
  const names = sandboxes();
  if (!S.selected) S.selected = new URLSearchParams(location.search).get("sandbox") || names.find((n) => n === "patch-bot") || names[0] || null;
  sel.innerHTML = names.map((n) => `<option ${n === S.selected ? "selected" : ""}>${esc(n)}</option>`).join("");
}
$("#sandbox").addEventListener("change", (e) => { S.selected = e.target.value; renderAll(); });
$("#polling").addEventListener("change", (e) => { S.showPolling = e.target.checked; renderJournal(); });

function renderAll() { renderPicker(); drawMap(); renderState(); renderJournal(); renderReleases(); }

async function load() {
  const r = await fetch("/api/state");
  const d = await r.json();
  S.events = d.events; S.seals = d.seals; S.releases = d.releases;
  renderAll();
}

function stream() {
  const es = new EventSource("/api/stream");
  es.onopen = () => { $("#live").textContent = "live"; $("#live").classList.add("on"); };
  es.onerror = () => { $("#live").textContent = "reconnecting"; $("#live").classList.remove("on"); };
  es.onmessage = (m) => {
    const item = JSON.parse(m.data);
    if (item.type === "release") load();
    else if (item.type === "journal") ingest(item.event);
  };
}
function ingest(e) {
  S.events.push(e);
  // match seals by sandbox id: a reused name can carry seals of earlier sandboxes
  if (e.kind === "sealed" && !S.seals.find((s) => s.sandbox_id === e.sandbox_id && s.active)) {
    S.seals.push({ sandbox_name: e.sandbox, sandbox_id: e.sandbox_id, sealed_at: e.ts, source: e.source, trigger: e, active: true });
  }
  if (e.kind === "unsealed") S.seals.filter((s) => s.sandbox_id === e.sandbox_id).forEach((s) => { s.active = false; });
  if (!S.selected) S.selected = e.sandbox;
  if (e.sandbox !== S.selected) { renderPicker(); return; }
  drawMap();
  renderState();
  const tb = $("#rows");
  if (tb.querySelector(".empty")) tb.innerHTML = "";
  if (S.showPolling || !isPolling(e)) { tb.insertAdjacentHTML("afterbegin", rowFor(e, true)); pulse(e); }
}

addEventListener("resize", () => { if (S.selected) drawMap(); });
load().then(() => { stream(); snow(); });
