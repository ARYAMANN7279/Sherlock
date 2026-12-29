// Sherlock web report. Plain JS, no libraries. Talks to the JSON API in server.py.
"use strict";

const $ = (s) => document.querySelector(s);
const state = { report: 0, block: 0, offset: 0, limit: 40, overview: null, total: 0 };

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n) => (n === null || n === undefined ? "n/a" : Number(n).toLocaleString());
const short = (h) => h.slice(0, 10) + "..." + h.slice(-6);

async function api(path) {
  const r = await fetch(path);
  const j = await r.json();
  if (!r.ok) throw new Error(j.error ? j.error.message : r.statusText);
  return j;
}

function chipClass(label) {
  if (label.startsWith("coinjoin")) return "chip cj";
  if (label.startsWith("change")) return "chip ch";
  if (label.startsWith("common_input") || label === "consolidation") return "chip ci";
  return "chip";
}

function bars(el, entries, opts = {}) {
  const max = Math.max(1, ...entries.map((e) => e[1]));
  el.innerHTML = entries
    .map(([name, v, label]) => `<div class="row"><span class="name" title="${esc(name)}">${esc(name)}</span>
      <span class="track"><span class="fill ${opts.blue ? "blue" : ""}" style="width:${(100 * v) / max}%"></span></span>
      <span class="num">${esc(label ?? fmt(v))}</span></div>`)
    .join("");
}

async function loadReports() {
  const list = await api("/api/reports");
  $("#report").innerHTML = list.map((r) => `<option value="${r.id}">${esc(r.name)} (${fmt(r.totals.transactions)} txs)</option>`).join("");
  await loadOverview();
}

async function loadOverview() {
  state.overview = await api(`/api/report/${state.report}`);
  const blocks = state.overview.blocks;
  $("#block").innerHTML = blocks.map((b, i) => `<option value="${i}">${b.height ?? "?"} (${fmt(b.tx_count)} txs)</option>`).join("");
  state.block = 0;
  renderClusters();
  await showBlock();
}

function renderSummary() {
  const s = state.overview.blocks[state.block];
  const ok = (v) => (v === null ? "n/a" : v ? '<span class="ok">yes</span>' : '<span class="notok">no</span>');
  const fr = s.fee_rate;
  const cards = [
    ["Height", fmt(s.height)],
    ["Time", new Date(s.time * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC"],
    ["Transactions", fmt(s.tx_count)],
    ["Total fees", s.total_fees === null ? "n/a" : fmt(s.total_fees) + " sats"],
    ["Median fee rate (per tx)", fr.p50 === null ? "n/a" : fr.p50.toFixed(2) + " sat/vB"],
    ["Median fee rate (per vbyte)", fr.vsize_weighted_median === null ? "n/a" : fr.vsize_weighted_median.toFixed(2) + " sat/vB"],
    ["Merkle root ok", ok(s.merkle_root_ok)],
    ["Coinbase = subsidy + fees", ok(s.coinbase_matches_fees)],
    ["Block hash", `<span class="v small">${esc(s.hash)}</span>`],
  ];
  $("#cards").innerHTML = cards.map(([k, v]) => `<div class="card${k === "Block hash" ? " wide" : ""}"><div class="k">${k}</div><div class="v">${v}</div></div>`).join("");
  bars($("#types"), Object.entries(s.output_script_types));
  const pts = ["min", "p10", "p25", "p50", "p75", "p90", "p99", "max"].filter((k) => fr[k] !== null);
  bars($("#fees"), pts.map((k) => [k, Math.log10(1 + fr[k]), fr[k].toFixed(2)]), { blue: true });
  bars($("#hits"), Object.entries(s.heuristic_tx_hits));
  const labels = Object.keys(s.finding_labels).sort();
  $("#label").innerHTML = `<option value="">All findings</option>` + labels.map((l) => `<option>${esc(l)}</option>`).join("");
}

async function showBlock() {
  renderSummary();
  state.offset = 0;
  await loadTxs();
}

async function loadTxs() {
  const q = encodeURIComponent($("#q").value);
  const label = encodeURIComponent($("#label").value);
  const d = await api(`/api/report/${state.report}/block/${state.block}/txs?q=${q}&label=${label}&offset=${state.offset}&limit=${state.limit}`);
  state.total = d.total;
  $("#txtable tbody").innerHTML = d.rows
    .map((r) => `<tr data-txid="${r.txid}"><td>${r.index}</td><td class="mono">${short(r.txid)}</td>
      <td>${r.inputs}/${r.outputs}</td><td>${r.feerate === null ? (r.coinbase ? "coinbase" : "n/a") : r.feerate.toFixed(1)}</td>
      <td>${r.labels.map((l) => `<span class="${chipClass(l)}">${esc(l)}</span>`).join("")}</td></tr>`)
    .join("") || `<tr><td colspan="5" class="muted">No transactions match.</td></tr>`;
  const end = Math.min(state.offset + state.limit, d.total);
  $("#pageinfo").textContent = d.total ? `${state.offset + 1}-${end} of ${fmt(d.total)}` : "0 results";
  $("#prev").disabled = state.offset === 0;
  $("#next").disabled = end >= d.total;
  document.querySelectorAll("#txtable tbody tr[data-txid]").forEach((tr) => tr.addEventListener("click", () => showTx(tr.dataset.txid, tr)));
}

async function showTx(txid, tr) {
  document.querySelectorAll("#txtable tr.sel").forEach((x) => x.classList.remove("sel"));
  if (tr) tr.classList.add("sel");
  const t = await api(`/api/report/${state.report}/tx/${txid}`);
  const findings = t.findings.length
    ? t.findings.map((f) => `<div class="finding"><div class="head"><span>${esc(f.label)} <span class="muted">(${esc(f.heuristic)})</span></span>
        <span class="muted">confidence ${f.confidence.toFixed(2)}<span class="conf"><span style="width:${f.confidence * 100}%"></span></span></span></div>
        <div>${esc(f.explanation)}</div></div>`).join("")
    : `<p class="muted">No heuristic fired for this transaction.</p>`;
  const ioRow = (x, isIn) => `<tr><td class="mono">${esc(x.address ?? (isIn ? x.prev ?? "coinbase" : "(no address)"))}</td>
      <td>${esc(x.type)}</td><td style="text-align:right">${x.value === null ? "?" : fmt(x.value)}</td></tr>`;
  const more = (n, shown) => (n > shown ? `<p class="muted">${n - shown} more not listed</p>` : "");
  $("#detail").innerHTML = `<h2>Transaction details</h2>
    <div class="mono">${esc(t.txid)}</div>
    <p class="muted">#${t.index} in block, ${fmt(t.vsize)} vB, fee ${t.fee === null ? "unknown" : fmt(t.fee) + " sats"}
      ${t.feerate === null ? "" : "(" + t.feerate.toFixed(2) + " sat/vB)"}, version ${t.version}, locktime ${t.locktime}${t.rbf ? ", signals RBF" : ""}</p>
    ${t.bip352_tweak ? `<p class="muted">BIP352 tweak: <span class="mono">${esc(t.bip352_tweak)}</span></p>` : ""}
    <h3>Findings</h3>${findings}
    <div class="io">
      <div><h3>Inputs (${t.input_count})</h3><table><tbody>${t.inputs.map((x) => ioRow(x, true)).join("")}</tbody></table>${more(t.input_count, t.inputs.length)}</div>
      <div><h3>Outputs (${t.output_count})</h3><table><tbody>${t.outputs.map((x) => ioRow(x, false)).join("")}</tbody></table>${more(t.output_count, t.outputs.length)}</div>
    </div>`;
}

function renderClusters() {
  const cl = state.overview.clusters;
  const T = state.overview.totals;
  $("#clusterinfo").textContent = `${fmt(T.clusters)} clusters with 2+ addresses, ${fmt(T.clustered_addresses)} addresses in total, largest has ${fmt(T.largest_cluster)}. CoinJoin txs are not used for linking.`;
  $("#clusters tbody").innerHTML = cl.slice(0, 25)
    .map((c) => `<tr data-id="${c.id}"><td>${c.id}</td><td>${fmt(c.size)}</td><td>${fmt(c.tx_count)}</td><td class="mono">${esc(c.addresses[0].slice(0, 26))}...</td></tr>`)
    .join("") || `<tr><td colspan="4" class="muted">No clusters.</td></tr>`;
  document.querySelectorAll("#clusters tbody tr[data-id]").forEach((tr) =>
    tr.addEventListener("click", () => {
      document.querySelectorAll("#clusters tr.sel").forEach((x) => x.classList.remove("sel"));
      tr.classList.add("sel");
      drawCluster(cl.find((c) => c.id === Number(tr.dataset.id)));
    }));
  if (cl.length) drawCluster(cl[0]);
}

function drawCluster(c) {
  const svg = $("#graph");
  if (!c || !c.graph) {
    svg.innerHTML = "";
    $("#graphinfo").textContent = "Graph is drawn for the 50 largest clusters.";
    return;
  }
  const { nodes, edges, truncated } = c.graph;
  const W = 520, H = 420, cx = W / 2, cy = H / 2, R = Math.min(W, H) / 2 - 30;
  const pos = {};
  nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / nodes.length;
    pos[n] = [cx + R * Math.cos(a), cy + R * Math.sin(a)];
  });
  const lines = edges.map((e) => `<line x1="${pos[e.a][0]}" y1="${pos[e.a][1]}" x2="${pos[e.b][0]}" y2="${pos[e.b][1]}"><title>${esc(e.txid)}</title></line>`);
  const dots = nodes.map((n) => `<circle cx="${pos[n][0]}" cy="${pos[n][1]}" r="${nodes.length > 30 ? 5 : 8}"><title>${esc(n)}</title></circle>`);
  svg.innerHTML = lines.join("") + dots.join("");
  $("#graphinfo").textContent = `Cluster ${c.id}: ${c.size} addresses linked by ${c.tx_count} tx(s). Lines are common-input links (hover for txid), dots are addresses.${truncated ? " Showing the first nodes only." : ""}`;
}

let timer = null;
$("#q").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { state.offset = 0; loadTxs(); }, 250); });
$("#label").addEventListener("change", () => { state.offset = 0; loadTxs(); });
$("#prev").addEventListener("click", () => { state.offset = Math.max(0, state.offset - state.limit); loadTxs(); });
$("#next").addEventListener("click", () => { state.offset += state.limit; loadTxs(); });
$("#report").addEventListener("change", (e) => { state.report = Number(e.target.value); loadOverview(); });
$("#block").addEventListener("change", (e) => { state.block = Number(e.target.value); showBlock(); });

loadReports().catch((e) => { document.querySelector("main").innerHTML = `<div class="panel notok">Could not load the report: ${esc(e.message)}</div>`; });
