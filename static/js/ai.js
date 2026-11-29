// =========================================================
// AI Monitor page
//   GET  /api/ai/metrics    precision / recall / F1 (held-out simulated test set)
//   POST /api/ai/simulate   add simulated voting traffic
//   POST /api/ai/scan       score all sessions with the chosen model
// =========================================================
const $ = (id) => document.getElementById(id);
let metrics = null;

async function api(url, body) {
  const res = await fetch(url, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "Server error." }));
  if (!res.ok || data.ok === false) throw new Error(data.error || "Something went wrong.");
  return data;
}
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const pct = (x) => (x * 100).toFixed(1) + "%";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg; t.className = "toast" + (kind ? " is-" + kind : ""); t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, 4000);
}

// ---------------- model performance ----------------
function showMetrics() {
  if (!metrics) return;
  const key = $("model").value;
  const m = metrics.metrics[key];
  $("mPrecision").textContent = pct(m.precision);
  $("mRecall").textContent = pct(m.recall);
  $("mF1").textContent = pct(m.f1);
  const other = key === "rules" ? "isolation_forest" : "rules";
  $("perfNote").textContent =
    `Held-out simulated test set (${m.n} sessions). False alarms: ${pct(m.flagged_rate_by_type.normal)}. ` +
    `${metrics.models[other]} F1: ${pct(metrics.metrics[other].f1)}.`;
}

// ---------------- actions ----------------
async function simulate() {
  $("simBtn").classList.add("is-busy");
  try {
    const d = await api("/api/ai/simulate", { n: 40 });
    toast(`${d.added} simulated sessions added (${d.total} in total). Now press Scan Activity.`, "ok");
  } catch (e) { toast(e.message, "err"); }
  finally { $("simBtn").classList.remove("is-busy"); }
}

async function scan() {
  $("scanBtn").classList.add("is-busy");
  const steps = document.querySelectorAll("#checks li");
  steps.forEach((li) => li.classList.remove("done"));
  $("progress").style.width = "0";
  $("scanMsg").className = "scan-msg";
  $("scanMsg").textContent = "Scanning…";
  try {
    const d = await api("/api/ai/scan", { model: $("model").value });
    for (let i = 0; i < steps.length; i++) {           // short animation of the checklist
      await sleep(250);
      steps[i].classList.add("done");
      $("progress").style.width = `${((i + 1) / steps.length) * 100}%`;
    }
    $("scanMsg").className = "scan-msg is-ok";
    $("scanMsg").textContent = "Scan completed successfully!";
    render(d);
  } catch (e) {
    $("scanMsg").textContent = e.message;
    toast(e.message, "err");
  } finally { $("scanBtn").classList.remove("is-busy"); }
}

// ---------------- rendering ----------------
function render(d) {
  $("sessions").innerHTML = d.sessions.map((s, i) => `
    <tr class="${s.live ? "live" : ""}">
      <td>${i + 1}</td><td>${esc(s.session)}</td><td>${esc(s.device)}</td>
      <td class="num ${s.suspicious ? "hi" : ""}">${s.score.toFixed(2)}</td>
      <td><span class="badge ${s.suspicious ? "badge--bad" : "badge--ok"}">${s.suspicious ? "Suspicious" : "Normal"}</span></td>
      <td class="wrap">${esc(s.reason)}</td><td>${esc(s.time)}</td>
    </tr>`).join("");
  $("sessCount").textContent = `Showing 1–${Math.min(5, d.sessions.length)} of ${d.summary.total.toLocaleString()} sessions`;

  const threats = d.threats.slice(0, 6);
  $("threats").innerHTML = threats.length ? threats.map((t, i) => `
    <tr><td>${i + 1}</td><td class="wrap">${esc(t.type)}</td><td class="wrap">${esc(t.details)}</td>
      <td><span class="badge ${t.severity === "High" ? "badge--bad" : "badge--med"}">${t.severity}</span></td>
      <td><span class="badge badge--flag">${t.status}</span></td></tr>`).join("")
    : `<tr><td colspan="5" class="empty">No suspicious sessions found.</td></tr>`;

  const s = d.summary;
  const alert = s.flagged > 0;
  $("statusMain").className = "status-main" + (alert ? " is-alert" : "");
  $("statusTitle").textContent = alert ? "Threats Flagged" : "System Secure";
  $("statusText").textContent = alert ? `${s.flagged} session(s) need review.` : "No critical threats at the moment.";
  $("sTotal").textContent = s.total.toLocaleString();
  $("sFlagged").textContent = `${s.flagged_pct}%`;
  $("sTime").textContent = `${s.scan_ms} ms`;
  drawChart(d.timeline);
}

function drawChart(points) {
  const W = 420, H = 230, L = 34, R = 12, T = 12, B = 26;
  const max = Math.max(1, ...points.map((p) => Math.max(p.anomalies, p.normal)));
  const x = (i) => L + (i * (W - L - R)) / (points.length - 1);
  const y = (v) => T + (1 - v / max) * (H - T - B);
  const line = (key) => points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p[key])}`).join(" ");
  let g = "";
  for (let k = 0; k <= 4; k++) {
    const v = Math.round((max * k) / 4);
    g += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="#ECE6DA"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
  }
  points.forEach((p, i) => { if (i % 2 === 1 || i === points.length - 1) g += `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${p.label}</text>`; });
  const area = `${line("anomalies")} L${x(points.length - 1)},${y(0)} L${x(0)},${y(0)} Z`;
  const dots = (key, color) => points.map((p, i) => `<circle cx="${x(i)}" cy="${y(p[key])}" r="4.5" fill="#fff" stroke="${color}" stroke-width="2.5"/>`).join("");
  $("chart").innerHTML = g +
    `<path d="${area}" fill="rgba(200,16,46,.12)"/>` +
    `<path d="${line("normal")}" fill="none" stroke="#E7B54C" stroke-width="2.5"/>` +
    `<path d="${line("anomalies")}" fill="none" stroke="#C8102E" stroke-width="2.5"/>` +
    dots("normal", "#E7B54C") + dots("anomalies", "#C8102E");
}

// ---------------- start ----------------
$("simBtn").onclick = simulate;
$("scanBtn").onclick = scan;
$("model").onchange = showMetrics;
$("viewAll").onclick = () => {
  const all = $("sessions").classList.toggle("show-all");
  $("viewAll").firstChild.textContent = all ? "Show Less " : "View All ";
};
api("/api/ai/metrics").then((d) => { metrics = d; showMetrics(); }).catch((e) => toast(e.message, "err"));
drawChart([0, 1, 2, 3, 4, 5].map((i) => ({ label: "", normal: 0, anomalies: 0 })));
