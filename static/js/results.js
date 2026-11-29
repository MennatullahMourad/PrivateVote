// =========================================================
// Results Board page — uses the same Vote API as the Vote page.
// =========================================================
const $ = (id) => document.getElementById(id);
let badIndex = null;

async function api(url, body) {
  const res = await fetch(url, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "Server error." }));
  if (!res.ok || data.ok === false) throw new Error(data.error || "Something went wrong.");
  return data;
}
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const short = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; };

function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg; t.className = "toast" + (kind ? " is-" + kind : ""); t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, 4000);
}

async function guard(btn, fn) {
  btn.classList.add("is-busy");
  try { await fn(); } catch (e) { toast(e.message, "err"); } finally { btn.classList.remove("is-busy"); }
}

function setBadge(state) {
  const b = $("chainBadge");
  b.className = "chain-badge" + (state === true ? " is-ok" : state === false ? " is-bad" : "");
  b.textContent = state === true ? "Chain verified" : state === false ? "Chain broken" : "Not verified";
}

async function load() {
  try {
    const d = await api("/api/vote/board");
    const rows = d.board;
    $("board").innerHTML = rows.length ? rows.map((r, i) => `
      <tr class="${r.index === badIndex ? "tampered" : ""}">
        <td>${r.index + 1}</td>
        <td class="mono" title="${esc(r.token_id)}">${esc(short(r.token_id, 14))}</td>
        <td class="mono" title="${esc(i ? rows[i - 1].chain_hash : "0".repeat(64))}">${esc(short(i ? rows[i - 1].chain_hash : "0".repeat(64), 12))}</td>
        <td class="mono" title="${esc(r.chain_hash)}">${esc(short(r.chain_hash, 12))}</td>
      </tr>`).join("") : `<tr><td colspan="4" class="empty">No votes yet.</td></tr>`;
    $("closeBtn").disabled = d.closed;
    $("stateText").textContent = d.closed
      ? "The election is closed. Press Tally to decrypt and count the ballots."
      : "Results are sealed until the election is closed.";
    document.querySelectorAll("[data-stat]").forEach((el) => {
      const v = d.stats[el.dataset.stat];
      el.textContent = typeof v === "number" ? v.toLocaleString() : v;
    });
  } catch (e) {
    $("board").innerHTML = `<tr><td colspan="4" class="empty">${esc(e.message)}</td></tr>`;
  }
}

$("verifyBtn").onclick = () => guard($("verifyBtn"), async () => {
  const d = await api("/api/vote/verify", {});
  badIndex = d.valid ? null : d.first_bad_index;
  setBadge(d.valid);
  toast(d.valid ? "Every entry matches its hash: the board was not changed."
                : `Entry #${d.first_bad_index + 1} was changed: its hash no longer matches.`, d.valid ? "ok" : "err");
  load();
});

$("refreshBtn").onclick = () => guard($("refreshBtn"), load);

$("receiptBtn").onclick = () => guard($("receiptBtn"), async () => {
  const d = await api("/api/vote/verify-receipt", { receipt: $("receipt").value.trim() });
  const p = $("receiptResult");
  p.hidden = false;
  p.className = "receipt-result " + (d.found ? "is-ok" : "is-bad");
  p.textContent = d.found ? "✔ Your vote is on the public board." : "✖ This receipt is not on the board.";
});

$("closeBtn").onclick = () => guard($("closeBtn"), async () => {
  await api("/api/vote/close", {});
  toast("Election closed.", "ok");
  load();
});

$("tallyBtn").onclick = () => guard($("tallyBtn"), async () => {
  const d = await api("/api/vote/tally", {});
  const total = Object.values(d.results).reduce((a, b) => a + b, 0);
  const rows = window.CANDIDATES.map((c) => ({ ...c, n: d.results[c.id] || 0 })).sort((a, b) => b.n - a.n);
  const top = rows[0];
  const tie = rows.filter((r) => r.n === top.n).length > 1;
  $("tally").innerHTML = rows.map((c) => {
    const pct = total ? Math.round((c.n / total) * 100) : 0;
    return `<div class="tally__row">
      <img src="/static/img/vote/${c.img}" alt="">
      <div><div class="tally__name">${esc(c.name)}<small>${esc(c.party)}</small></div>
        <div class="tally__bar"><i style="width:${pct}%;background:${c.color}"></i></div></div>
      <div class="tally__num">${pct}%<small>${c.n} vote${c.n === 1 ? "" : "s"}</small></div>
    </div>`;
  }).join("") + `<p class="tally__winner">${total === 0 ? "No votes were cast." : tie ? "Result: tie." : `Winner: ${esc(top.name)} (${esc(top.party)})`}</p>`;
});

load();
