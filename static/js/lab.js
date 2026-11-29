// =========================================================
// Crypto Lab page
// Talks to the Flask API in app.py:
//   GET  /api/algorithms      list of algorithms (from crypto_core/registry.py)
//   POST /api/run             encrypt | decrypt | hash | verify
//   POST /api/generate-key    One-Time Pad key / RSA key pair
//   POST /api/compare         Compare All table
// =========================================================

// Names shown on the page (the registry keys stay short).
const DISPLAY = {
  "Caesar": "Caesar Cipher", "Affine": "Affine Cipher", "Monoalphabetic": "Monoalphabetic Cipher",
  "Playfair": "Playfair Cipher", "Hill": "Hill Cipher", "Vigenere": "Vigenère Cipher",
  "Autokey": "Autokey Cipher", "One-Time Pad": "One-Time Pad", "Rail Fence": "Rail Fence Cipher",
  "Row Transposition": "Row Transposition Cipher", "DES": "DES", "3DES": "3DES", "AES": "AES-256",
  "RSA": "RSA-2048", "SHA-256": "SHA-256", "HMAC-SHA256": "HMAC-SHA256",
};

// Short explanations for the "About Cryptography" tab.
const INFO = {
  "Caesar": "Shifts every letter by a fixed number k: C = (P + k) mod 26. Only 25 useful keys, so it is broken by trying them all.",
  "Affine": "C = (a·P + b) mod 26. 'a' must have an inverse mod 26 (gcd(a, 26) = 1), otherwise decryption is impossible.",
  "Monoalphabetic": "Every letter is replaced by a fixed letter from a mixed alphabet. 26! keys, but letter frequencies still leak.",
  "Playfair": "Encrypts pairs of letters with a 5×5 key matrix (I/J share a cell), which hides single-letter frequencies.",
  "Hill": "Encrypts blocks of letters with matrix multiplication: C = K·P mod 26. The key matrix must be invertible mod 26.",
  "Vigenere": "Polyalphabetic: each letter of the repeating keyword gives a different shift, which flattens letter frequencies.",
  "Autokey": "Like Vigenère, but the key stream is the keyword followed by the plaintext itself, so the key never repeats.",
  "One-Time Pad": "A truly random key as long as the message, used only once. Unbreakable in theory, but hard to manage in practice.",
  "Rail Fence": "Transposition: writes the text in a zig-zag over N rails and reads it row by row. Letters are kept, only reordered.",
  "Row Transposition": "Writes the text in rows under the key columns and reads the columns in key order.",
  "DES": "64-bit blocks, 56-bit effective key, 16 Feistel rounds. Its key is too short today, so it can be brute-forced.",
  "3DES": "Applies DES three times (encrypt–decrypt–encrypt) with a longer key. Stronger than DES, but slow and now deprecated.",
  "AES": "128-bit blocks, 128/192/256-bit keys and 10/12/14 rounds of substitution, permutation, mixing and key-adding. We use AES-256.",
  "RSA": "Public-key cipher: encrypt with the public key (e, n), decrypt with the private key (d, n). Its security rests on factoring n = p·q.",
  "SHA-256": "One-way hash: a 256-bit fingerprint of the text. Changing one character changes the whole hash.",
  "HMAC-SHA256": "A keyed hash: proves the text was not changed AND that it was made by someone who knows the secret key.",
};

const CHECK = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>';
const CROSS = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12"/></svg>';
const COMPARE_DEFAULT = "HELLO";

const $ = (id) => document.getElementById(id);
let algorithms = [];
let currentCat = "Classical";

async function api(url, body) {
  const res = await fetch(url, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "Server error." }));
  if (!res.ok || data.ok === false) throw new Error(data.error || "Something went wrong.");
  return data;
}

function setStatus(text, kind) {
  $("statusText").textContent = text;
  $("status").className = "status" + (kind ? " is-" + kind : "");
}

const current = () => algorithms.find((a) => a.name === $("algo").value);
const isRSA = () => current()?.name === "RSA";

// ---------------- categories and algorithm select ----------------
function selectCategory(cat) {
  currentCat = cat;
  document.querySelectorAll(".chip").forEach((c) => c.classList.toggle("is-active", c.dataset.cat === cat));
  const list = algorithms.filter((a) => a.category === cat);
  $("algo").innerHTML = list.map((a) => `<option value="${a.name}">${DISPLAY[a.name] || a.name}</option>`).join("");
  onAlgoChange();
}

function onAlgoChange() {
  const a = current();
  if (!a) return;
  const rsa = a.name === "RSA";
  $("keyBlock").hidden = !a.needs_key;
  $("key").hidden = rsa;
  $("rsaKeys").hidden = !rsa;
  $("keyLabel").textContent = rsa ? "Key pair" : "Key";
  $("key").placeholder = `Enter key (${a.key_hint})`;
  $("key").value = "";
  $("genBtn").hidden = !(rsa || a.name === "One-Time Pad");
  $("genBtn").textContent = rsa ? "Generate RSA key pair" : "Generate random key";
  setStatus("Execution Time: -- ms");
}

// ---------------- actions ----------------
async function run(op) {
  const a = current();
  const btn = $({ encrypt: "encBtn", decrypt: "decBtn", hash: "hashBtn", verify: "verBtn" }[op]);
  const key = isRSA() ? $("pubKey").value : $("key").value;
  btn.classList.add("is-busy");
  try {
    const data = await api("/api/run", {
      algorithm: a.name, operation: op, text: $("input").value,
      key, private_key: $("privKey").value, expected: $("output").value,
    });
    if (op === "verify") {
      const good = !/^NO MATCH|changed the text/.test(data.output);
      setStatus(data.output.split("\n")[0] + `  (${data.ms} ms)`, good ? "ok" : "err");
      if (!a.hashing) $("output").value = data.output.split("\n\n").slice(1).join("\n\n");
    } else {
      $("output").value = data.output;
      setStatus(`Execution Time: ${data.ms} ms`, "ok");
      if (op === "encrypt") compare($("input").value);
    }
  } catch (e) {
    setStatus(e.message, "err");
  } finally {
    btn.classList.remove("is-busy");
  }
}

async function generateKey() {
  const a = current();
  $("genBtn").classList.add("is-busy");
  try {
    const data = await api("/api/generate-key", { algorithm: a.name, text: $("input").value });
    if (isRSA()) { $("pubKey").value = data.key; $("privKey").value = data.private_key; }
    else $("key").value = data.key;
    setStatus(isRSA() ? "RSA-2048 key pair generated." : "Random key generated: use it once only.", "ok");
  } catch (e) {
    setStatus(e.message, "err");
  } finally {
    $("genBtn").classList.remove("is-busy");
  }
}

// ---------------- Compare All ----------------
function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}
const short = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; };

async function compare(text) {
  text = text || COMPARE_DEFAULT;
  $("cmpText").textContent = short(text, 40);
  const body = $("cmpTable").querySelector("tbody");
  try {
    const data = await api("/api/compare", { text });
    body.innerHTML = data.rows.map((r) => {
      const rt = r.roundtrip_ok === null ? "—" : r.roundtrip_ok ? CHECK : CROSS;
      const cls = r.roundtrip_ok === null ? "" : r.roundtrip_ok ? "yes" : "no";
      return `<tr>
        <td>${esc(DISPLAY[r.name] || r.name)}</td>
        <td>${esc(r.category)}</td>
        <td class="mono">${esc(r.key ? short(r.key, 12) : "-")}</td>
        <td class="mono ${r.error ? "err" : ""}" title="${esc(r.output)}">${esc(r.error || short(r.output, 26))}</td>
        <td class="${cls}">${r.error ? "" : rt}</td>
        <td>${r.error ? "" : Number(r.ms).toFixed(2)}</td>
      </tr>`;
    }).join("");
  } catch (e) {
    body.innerHTML = `<tr><td colspan="6" class="empty err">${esc(e.message)}</td></tr>`;
  }
}

// ---------------- tabs + about ----------------
function setupTabs() {
  document.querySelectorAll(".tab").forEach((t) => {
    t.onclick = () => {
      document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("is-active", x === t));
      $("pane-compare").hidden = t.dataset.tab !== "compare";
      $("pane-about").hidden = t.dataset.tab !== "about";
    };
  });
}

function renderAbout() {
  $("aboutGrid").innerHTML = algorithms.map((a) => `
    <div class="about-card">
      <span class="cat">${esc(a.category)}</span>
      <h3>${esc(DISPLAY[a.name] || a.name)}</h3>
      <p>${esc(INFO[a.name] || "")}</p>
    </div>`).join("");
}

// ---------------- start ----------------
async function init() {
  document.querySelectorAll(".chip").forEach((c) => { c.onclick = () => selectCategory(c.dataset.cat); });
  $("algo").onchange = onAlgoChange;
  $("genBtn").onclick = generateKey;
  ["encBtn", "decBtn", "hashBtn", "verBtn"].forEach((id) => { $(id).onclick = () => run($(id).dataset.op); });
  $("copyBtn").onclick = () => navigator.clipboard?.writeText($("output").value);
  $("swapBtn").onclick = () => { $("input").value = $("output").value; $("output").value = ""; };
  setupTabs();
  try {
    algorithms = (await api("/api/algorithms")).algorithms;
    selectCategory(currentCat);
    renderAbout();
    compare(COMPARE_DEFAULT);
  } catch (e) {
    setStatus("Could not load the algorithms: " + e.message, "err");
  }
}

init();
