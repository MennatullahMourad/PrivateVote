// =========================================================
// Vote page
// Talks to the Flask API in app.py (/api/vote/...), which calls voting/election.py.
// The ballot is kept ONLY in this page's memory: it is the voter's secret and is
// sent back to the server only when casting the vote.
// =========================================================
const $ = (id) => document.getElementById(id);
const CHECK = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>';
const CROSS = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12"/></svg>';

let ballot = null;        // from the Registrar (blind-signed)
let usedBallot = null;    // kept after voting, only for the "vote twice" attack
let receipt = null;
let tamperedIndex = null;

async function api(url, body) {
  const res = await fetch(url, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "Server error." }));
  if (!res.ok || data.ok === false) throw new Error(data.error || "Something went wrong.");
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}
const short = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; };

function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (kind ? " is-" + kind : "");
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 4200);
}

function log(msg, ok = true) {
  const list = $("log");
  list.querySelector(".log__empty")?.remove();
  const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const li = document.createElement("li");
  li.className = ok ? "ok" : "bad";
  li.innerHTML = `<span class="dot">${ok ? CHECK : CROSS}</span><time>${time}</time><span>${esc(msg)}</span>`;
  list.prepend(li);
}

async function busy(btn, fn) {
  btn.classList.add("is-busy");
  try { await fn(); } catch (e) { toast(e.message, "err"); log(e.message, false); }
  finally { btn.classList.remove("is-busy"); }
}

// ---------------- Registrar ----------------
function register() {
  return busy($("regBtn"), async () => {
    const voterId = $("voterId").value.trim();
    log(`Ballot requested for voter ${voterId || "?"}`);
    const data = await api("/api/vote/register", { voter_id: voterId });
    ballot = data.ballot;
    log("Blind signature received");
    log("Ready to vote");
    toast("Your ballot was signed without the Registrar seeing it. Choose a candidate.", "ok");
    refresh();
  });
}

// ---------------- Voting booth ----------------
function cast() {
  return busy($("castBtn"), async () => {
    const choice = document.querySelector('input[name="candidate"]:checked');
    if (!ballot) throw new Error("Get your blind-signed ballot from the Registrar first.");
    if (!choice) throw new Error("Please choose a candidate.");
    const data = await api("/api/vote/cast", { ballot, candidate: choice.value });
    receipt = data.receipt;
    usedBallot = ballot;
    ballot = null;
    $("receipt").textContent = short(receipt, 40);
    $("receipt").title = receipt;
    $("receiptBox").hidden = false;
    log("Vote cast and sealed");
    toast("Vote cast. Keep your receipt to check it on the public board.", "ok");
    document.querySelectorAll('input[name="candidate"]').forEach((r) => { r.checked = false; });
    refresh();
  });
}

function checkReceipt() {
  return busy($("checkReceiptBtn"), async () => {
    const data = await api("/api/vote/verify-receipt", { receipt });
    if (data.found) { log("Receipt found on the public board"); toast("Your vote is on the public board.", "ok"); }
    else { log("Receipt NOT found on the board", false); toast("Your receipt was not found on the board!", "err"); }
  });
}

// ---------------- Attacker mode ----------------
function toggleAttacker() {
  const on = $("atkActions").hidden;
  $("atkActions").hidden = !on;
  $("attacker").classList.toggle("is-on", on);
  $("atkToggle").textContent = on ? "Disable" : "Enable";
  $("atkToggle").setAttribute("aria-pressed", String(on));
}

function attack(btn) {
  const type = btn.dataset.attack;
  return busy(btn, async () => {
    const body = { type };
    if (type === "double") body.ballot = usedBallot;
    if (type === "edit") body.index = 0;
    const data = await api("/api/vote/attack", body);
    if (type === "edit") {
      if (data.detected) {
        tamperedIndex = data.first_bad_index;
        log(`Attack detected: board entry #${(data.first_bad_index ?? 0) + 1} was changed`, false);
        toast("Tampering detected: the hash chain no longer matches.", "ok");
      } else {
        log("Edit NOT detected by verify_board()", false);
        toast("Warning: the change was not detected.", "err");
      }
    } else if (data.blocked) {
      log(`Attack blocked: ${data.reason}`, false);
      toast(`Blocked: ${data.reason}`, "ok");
    } else {
      log("Attack was NOT blocked", false);
      toast("Warning: the attack was not blocked.", "err");
    }
    refresh();
  });
}

// ---------------- Bulletin board ----------------
function renderBoard(rows) {
  const body = $("board");
  if (!rows.length) { body.innerHTML = `<tr><td colspan="3" class="empty">No votes yet.</td></tr>`; return; }
  body.innerHTML = rows.slice().reverse().map((r) => `
    <tr class="${r.index === tamperedIndex ? "tampered" : ""}">
      <td>${r.index + 1}</td>
      <td class="mono" title="${esc(r.token_id)}">${esc(short(r.token_id, 12))}</td>
      <td class="mono" title="${esc(r.chain_hash)}">${esc(short(r.chain_hash, 10))}</td>
    </tr>`).join("");
}

function renderStats(stats) {
  if (!stats) return;
  document.querySelectorAll("[data-stat]").forEach((el) => {
    const v = stats[el.dataset.stat];
    el.textContent = typeof v === "number" ? v.toLocaleString() : v;
    if (el.dataset.stat === "integrity") el.closest(".stat").classList.toggle("is-broken", v === "Broken");
  });
}

async function refresh() {
  try {
    const data = await api("/api/vote/board");
    renderBoard(data.board);
    renderStats(data.stats);
    $("closeBtn").disabled = data.closed;
    $("castBtn").disabled = data.closed;
    $("regBtn").disabled = data.closed;
  } catch (e) {
    $("board").innerHTML = `<tr><td colspan="3" class="empty">${esc(e.message)}</td></tr>`;
  }
}

function closeElection() {
  return busy($("closeBtn"), async () => {
    await api("/api/vote/close", {});
    log("Election closed: ballots can now be decrypted");
    toast("Election closed. Press Tally to count the votes.", "ok");
    refresh();
  });
}

function tally() {
  return busy($("tallyBtn"), async () => {
    const data = await api("/api/vote/tally", {});
    const total = Object.values(data.results).reduce((a, b) => a + b, 0);
    const max = Math.max(1, ...Object.values(data.results));
    $("bars").innerHTML = window.CANDIDATES.map((c) => {
      const n = data.results[c.id] || 0;
      const pct = total ? Math.round((n / total) * 100) : 0;
      return `<div class="bar-col" title="${esc(c.name)}: ${n} vote(s)">
        <span>${pct}%</span><i style="height:${(n / max) * 70}%;background:${c.color}"></i><b>${c.id}</b></div>`;
    }).join("");
    log(`Votes tallied: ${total} counted`);
  });
}

function verifyChain() {
  return busy($("verifyBtn"), async () => {
    const data = await api("/api/vote/verify", {});
    if (data.valid) { log("Hash chain verified: no entry was changed"); toast("Board verified: every entry is intact.", "ok"); }
    else {
      tamperedIndex = data.first_bad_index;
      log(`Hash chain BROKEN at entry #${data.first_bad_index + 1}`, false);
      toast(`Tampering detected at entry #${data.first_bad_index + 1}.`, "err");
      refresh();
    }
  });
}

// ---------------- start ----------------
$("regBtn").onclick = register;
$("voterId").addEventListener("keydown", (e) => { if (e.key === "Enter") register(); });
$("castBtn").onclick = cast;
$("checkReceiptBtn").onclick = checkReceipt;
$("atkToggle").onclick = toggleAttacker;
document.querySelectorAll("[data-attack]").forEach((b) => { b.onclick = () => attack(b); });
$("closeBtn").onclick = closeElection;
$("tallyBtn").onclick = tally;
$("verifyBtn").onclick = verifyChain;
refresh();
