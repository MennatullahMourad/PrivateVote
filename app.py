"""
PrivateVote — Flask web app.

Run:
    python -m pip install -r requirements.txt
    python app.py
Then open http://127.0.0.1:5000
"""
import re
import time
from functools import lru_cache
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from markupsafe import Markup

from crypto_core import classical, modern
from crypto_core.registry import ALGORITHMS, CATEGORIES, compare_all
from voting import Election
from ai_monitor import MODELS, build_and_evaluate, session_features, simulate_sessions

app = Flask(__name__)

# (endpoint, label in the menu)
NAV = [
    ("home", "Home"),
    ("lab", "Crypto Lab"),
    ("vote", "Vote"),
    ("results", "Results Board"),
    ("ai", "AI Monitor"),
    ("about", "About"),
]

NOT_READY = "This part is not implemented yet."


ICON_DIR = Path(__file__).parent / "static" / "img" / "icons"


@lru_cache(maxsize=None)
def _icon_svg(name):
    svg = (ICON_DIR / f"{name}.svg").read_text(encoding="utf-8")
    svg = re.sub(r"<!--.*?-->", "", svg, flags=re.S).strip()
    return re.sub(r'class="[^"]*"', 'class="icon" aria-hidden="true"', svg, count=1)


def icon(name, extra=""):
    """Inline a Lucide SVG icon from static/img/icons: {{ icon('lock') }}"""
    svg = _icon_svg(name)
    if extra:
        svg = svg.replace('class="icon"', f'class="icon {extra}"', 1)
    return Markup(svg)


@app.context_processor
def inject_globals():
    return {"nav": NAV, "icon": icon}


# ------------------------------------------------------------------ pages
def site_stats():
    """Numbers for the stats rows, computed from the running election.
    Zero / "—" while the voting module is not implemented yet.
    Suspicious sessions come from the AI monitor once it is connected."""
    stats = {"registered": 0, "votes": 0, "integrity": "—",
             "suspicious": sum(1 for r in AI["results"] if r["is_suspicious"])}
    election, err = get_election()
    if err:
        return stats
    try:
        stats["registered"] = len(election.issued_ids)
        stats["votes"] = len(election.board)
        ok, _ = election.verify_board()
        stats["integrity"] = "100%" if ok else "Broken"
    except (NotImplementedError, AttributeError):
        pass
    return stats


@app.route("/")
def home():
    return render_template("index.html", active="home", stats=site_stats())


@app.route("/lab")
def lab():
    return render_template("lab.html", active="lab")


@app.route("/vote")
def vote():
    return render_template("vote.html", active="vote", stats=site_stats(), candidates=CANDIDATES)


@app.route("/results")
def results():
    return render_template("results.html", active="results", stats=site_stats(), candidates=CANDIDATES)


@app.route("/ai")
def ai():
    return render_template("ai.html", active="ai", models=MODELS)


@app.route("/about")
def about():
    return render_template("about.html", active="about")


# ------------------------------------------------------------------ Crypto Lab API
def error(message, status=400):
    return jsonify(ok=False, error=message), status


def safe_call(fn, *args):
    """Run a crypto function and turn its exceptions into JSON errors.
    ValueError -> message for the user (wrong key, bad input, modified data)
    NotImplementedError -> the teammate has not written this function yet."""
    try:
        return fn(*args), None
    except NotImplementedError:
        return None, error(NOT_READY, 501)
    except ValueError as e:
        return None, error(str(e))


@app.get("/api/algorithms")
def api_algorithms():
    items = [
        {
            "name": name,
            "category": a["category"],
            "key_hint": a["key_hint"],
            "sample_key": a["sample_key"],
            "hashing": a["decrypt"] is None,
            "needs_key": a["sample_key"] != "",
        }
        for name, a in ALGORITHMS.items()
    ]
    return jsonify(categories=CATEGORIES, algorithms=items)


@app.post("/api/run")
def api_run():
    """
    JSON in:  {algorithm, operation: encrypt|decrypt|hash|verify, text, key, expected}
              RSA: key = public PEM for encrypt, private_key = private PEM for decrypt
    JSON out: {ok, output, ms} or {ok: false, error}
    """
    data = request.get_json(silent=True) or {}
    name = data.get("algorithm", "")
    op = data.get("operation", "")
    text = data.get("text", "")
    key = (data.get("key") or "").strip()

    algo = ALGORITHMS.get(name)
    if algo is None:
        return error(f"Unknown algorithm: {name}")
    if op not in ("encrypt", "decrypt", "hash", "verify"):
        return error(f"Unknown operation: {op}")
    if not text:
        return error("Please enter some text first.")
    hashing = algo["decrypt"] is None
    if hashing and op in ("encrypt", "decrypt"):
        return error(f"{name} is a one-way hash: use Hash or Verify.")
    if not hashing and op == "hash":
        return error(f"{name} is a cipher: use Encrypt or Decrypt.")
    if algo["sample_key"] != "" and not key and name != "RSA":
        return error("Please enter a key.")

    t0 = time.perf_counter()
    if op == "verify":
        out, err = _verify(name, algo, text, key, data)
    elif name == "RSA":
        pem = key if op == "encrypt" else (data.get("private_key") or "").strip()
        if not pem:
            return error("Generate an RSA key pair first.")
        out, err = safe_call(algo[op], text, pem)
    elif op == "hash":
        out, err = safe_call(algo["encrypt"], text, key)
    else:
        out, err = safe_call(algo[op], text, key)
    ms = (time.perf_counter() - t0) * 1000
    if err:
        return err
    return jsonify(ok=True, output=out, ms=round(ms, 3))


def _verify(name, algo, text, key, data):
    """Hashing: does the text match the expected hash?
    Ciphers: does decrypt(encrypt(text)) give the text back?"""
    if algo["decrypt"] is None:
        expected = (data.get("expected") or "").strip()
        if not expected:
            return None, error("Put the expected hash in the Output box, then press Verify.")
        if name == "SHA-256":
            ok, err = safe_call(modern.verify_hash, text, expected)
        else:
            ok, err = safe_call(modern.verify_hmac, text, key, expected)
        if err:
            return None, err
        return ("MATCH: the text is unchanged." if ok
                else "NO MATCH: the text or the key was changed."), None

    if name == "RSA":
        pub, priv = key, (data.get("private_key") or "").strip()
        if not (pub and priv):
            return None, error("Generate an RSA key pair first.")
        enc, err = safe_call(algo["encrypt"], text, pub)
        back, err = (None, err) if err else safe_call(algo["decrypt"], enc, priv)
    else:
        enc, err = safe_call(algo["encrypt"], text, key)
        back, err = (None, err) if err else safe_call(algo["decrypt"], enc, key)
    if err:
        return None, err
    same = back == text or _letters(back) == _letters(text)
    return (f"Round-trip OK: decrypting gives back the original text.\n\n{back}" if same
            else f"Round-trip changed the text (letters-only ciphers drop spaces/padding):\n\n{back}"), None


def _letters(s):
    return "".join(ch for ch in s.upper() if ch.isalpha()).replace("J", "I").rstrip("XZ")


@app.post("/api/generate-key")
def api_generate_key():
    data = request.get_json(silent=True) or {}
    name = data.get("algorithm", "")
    if name == "One-Time Pad":
        text = data.get("text", "")
        if not text:
            return error("Type the message first: the One-Time Pad key must be as long as it.")
        key, err = safe_call(classical.generate_otp_key, text)
        return err or jsonify(ok=True, key=key)
    if name == "RSA":
        pair, err = safe_call(modern.rsa_generate, 2048)
        if err:
            return err
        private_pem, public_pem = pair
        return jsonify(ok=True, key=public_pem, private_key=private_pem)
    return error(f"{name} has no key generator.")


@app.post("/api/compare")
def api_compare():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text:
        return error("Please enter some text first.")
    rows, err = safe_call(compare_all, text)
    return err or jsonify(ok=True, rows=rows)


# ------------------------------------------------------------------ Vote API
# One demo election per server run. The voting logic lives in voting/election.py;
# these routes only pass data between the page and that module.
CANDIDATES = [
    {"id": "A", "name": "Candidate A", "party": "Unity Party", "img": "candidate-a.png", "color": "#C8102E"},
    {"id": "B", "name": "Candidate B", "party": "Progress Party", "img": "candidate-b.png", "color": "#2563EB"},
    {"id": "C", "name": "Candidate C", "party": "Future Party", "img": "candidate-c.png", "color": "#E7B54C"},
    {"id": "D", "name": "Candidate D", "party": "Hope Party", "img": "candidate-d.png", "color": "#7C3AED"},
]
DEMO_VOTER_IDS = [f"2024{n:03d}" for n in range(1, 51)]      # 2024001 … 2024050
_election = None


def get_election(reset=False):
    """Create the election on first use (so the site still runs while
    voting/election.py is not implemented). Returns (election, error_response)."""
    global _election
    if reset:
        _election = None
    if _election is None:
        try:
            _election = Election([c["id"] for c in CANDIDATES], DEMO_VOTER_IDS)
        except NotImplementedError:
            return None, error(NOT_READY, 501)
    return _election, None


def vote_call(fn, *args):
    """Like safe_call, for election methods."""
    election, err = get_election()
    if err:
        return None, err
    return safe_call(getattr(election, fn), *args)


@app.get("/api/vote/info")
def api_vote_info():
    return jsonify(ok=True, candidates=CANDIDATES, voter_id_example=DEMO_VOTER_IDS[0],
                   voter_id_range=f"{DEMO_VOTER_IDS[0]}–{DEMO_VOTER_IDS[-1]}")


@app.post("/api/vote/register")
def api_vote_register():
    voter_id = ((request.get_json(silent=True) or {}).get("voter_id") or "").strip()
    if not voter_id:
        return error("Please enter your Voter ID.")
    ballot, err = vote_call("register_and_get_ballot", voter_id)
    return err or jsonify(ok=True, ballot=ballot)


@app.post("/api/vote/cast")
def api_vote_cast():
    data = request.get_json(silent=True) or {}
    ballot, candidate = data.get("ballot"), data.get("candidate")
    if not ballot:
        return error("Get your blind-signed ballot from the Registrar first.")
    if candidate not in [c["id"] for c in CANDIDATES]:
        return error("Please choose a candidate.")
    receipt, err = vote_call("cast_vote", ballot, candidate)
    return err or jsonify(ok=True, receipt=receipt)


@app.get("/api/vote/board")
def api_vote_board():
    election, err = get_election()
    if err:
        return err
    try:
        board = election.board
        closed = bool(getattr(election, "closed", False))
    except NotImplementedError:
        return error(NOT_READY, 501)
    return jsonify(ok=True, board=board, closed=closed, stats=site_stats())


@app.post("/api/vote/close")
def api_vote_close():
    _, err = vote_call("close")
    return err or jsonify(ok=True)


@app.post("/api/vote/tally")
def api_vote_tally():
    results, err = vote_call("tally")
    return err or jsonify(ok=True, results=results)


@app.post("/api/vote/verify")
def api_vote_verify():
    res, err = vote_call("verify_board")
    if err:
        return err
    ok, bad = res
    return jsonify(ok=True, valid=ok, first_bad_index=bad)


@app.post("/api/vote/verify-receipt")
def api_vote_verify_receipt():
    receipt = ((request.get_json(silent=True) or {}).get("receipt") or "").strip()
    if not receipt:
        return error("Paste your receipt first.")
    found, err = vote_call("verify_receipt", receipt)
    return err or jsonify(ok=True, found=found)


@app.post("/api/vote/attack")
def api_vote_attack():
    """Attacker mode for the live demo. Each attack must be REJECTED or DETECTED
    by the election; the page shows what happened."""
    data = request.get_json(silent=True) or {}
    kind = data.get("type")
    if kind == "double":
        if not data.get("ballot"):
            return error("Cast a vote first, then try to reuse the same ballot.")
        _, err = vote_call("attack_double_vote", data["ballot"])
    elif kind == "forge":
        _, err = vote_call("attack_forge_token")
    elif kind == "edit":
        _, err = vote_call("attack_edit_board", int(data.get("index", 0)))
        if not err:
            res, err = vote_call("verify_board")
            if not err:
                return jsonify(ok=True, blocked=False, detected=not res[0], first_bad_index=res[1])
    else:
        return error("Unknown attack.")
    if err:
        response, status = err
        if status == 400:      # ValueError = the system rejected the attack
            return jsonify(ok=True, blocked=True, reason=response.get_json()["error"])
        return err
    return jsonify(ok=True, blocked=False)


@app.post("/api/vote/reset")
def api_vote_reset():
    _, err = get_election(reset=True)
    return err or jsonify(ok=True)


# ------------------------------------------------------------------ AI Monitor API
# Models are trained once (on simulated NORMAL sessions) and evaluated on a
# held-out simulated test set. "Simulate Traffic" adds new simulated sessions;
# "Scan Activity" scores them together with the real election activity log.
AI = {"models": None, "metrics": None, "sessions": [], "results": [], "scan_ms": None, "batch": 0}


def ai_models():
    if AI["models"] is None:
        AI["models"], AI["metrics"] = build_and_evaluate(seed=42)
    return AI["models"], AI["metrics"]


def live_sessions():
    """Sessions from the running election (empty while voting is not implemented)."""
    election, err = get_election()
    if err:
        return []
    try:
        return session_features(election.activity_log)
    except (NotImplementedError, AttributeError, KeyError):
        return []


@app.get("/api/ai/metrics")
def api_ai_metrics():
    _, metrics = ai_models()
    return jsonify(ok=True, metrics=metrics, models={k: c.name for k, c in MODELS.items()},
                   data={"train_normal": 800, "test_normal": 400, "test_attacks": 100,
                         "note": "Simulated data. Metrics are on a held-out simulated test set."})


@app.post("/api/ai/simulate")
def api_ai_simulate():
    """Add a batch of simulated traffic: mostly normal voters, a few attacks."""
    n = max(10, min(int((request.get_json(silent=True) or {}).get("n", 40)), 200))
    AI["batch"] += 1
    rows, labels = simulate_sessions(n_normal=n - n // 8, n_attack=n // 8, seed=1000 + AI["batch"])
    now = time.time()
    for i, r in enumerate(rows):
        r["time"] = now - 3600 + 3600 * (i + 1) / len(rows)        # spread over the last hour
    AI["sessions"] = (AI["sessions"] + rows)[-2000:]
    return jsonify(ok=True, added=len(rows), total=len(AI["sessions"]))


@app.post("/api/ai/scan")
def api_ai_scan():
    key = (request.get_json(silent=True) or {}).get("model", "isolation_forest")
    models, _ = ai_models()
    if key not in models:
        return error("Unknown model.")
    live = live_sessions()
    now = time.time()
    for r in live:
        r.setdefault("time", now)
    sessions = AI["sessions"] + live
    if not sessions:
        return error("No activity yet: press Simulate Traffic or cast some votes first.")
    t0 = time.perf_counter()
    results = models[key].score(sessions)
    AI["scan_ms"] = (time.perf_counter() - t0) * 1000
    for r, f in zip(results, sessions):
        r["time"] = f["time"]
        r["live"] = f.get("_type") == "live"
    AI["results"] = results
    return jsonify(ok=True, **ai_summary(results, models[key].name))


def ai_summary(results, model_name):
    flagged = [r for r in results if r["is_suspicious"]]
    fmt = lambda t: time.strftime("%I:%M %p", time.localtime(t))
    recent = sorted(results, key=lambda r: r["time"], reverse=True)
    sessions = [{"session": r["session"], "device": r["device"], "score": r["score"],
                 "suspicious": r["is_suspicious"], "live": r["live"], "time": fmt(r["time"]),
                 "reason": ", ".join(r["reasons"]) if r["reasons"] else
                           ("Unusual combination of features" if r["is_suspicious"] else "Regular activity")}
                for r in recent[:50]]                   # the page shows the newest 50
    threats = []
    for r in sorted(flagged, key=lambda r: r["time"], reverse=True):
        kinds = r["reasons"] or ["Unusual combination of features"]
        threats.append({"type": kinds[0], "details": f'{r["device"]} · score {r["score"]:.3f}'
                        + (f' · +{len(kinds) - 1} more' if len(kinds) > 1 else ""),
                        "severity": "High" if len(kinds) > 1 or r["score"] >= 0.999 else "Medium",
                        "status": "Flagged"})
    end = max(r["time"] for r in results)
    buckets = []
    for b in range(6, 0, -1):
        lo, hi = end - b * 600, end - (b - 1) * 600
        inb = [r for r in results if lo < r["time"] <= hi]
        buckets.append({"label": fmt(hi), "normal": sum(not r["is_suspicious"] for r in inb),
                        "anomalies": sum(r["is_suspicious"] for r in inb)})
    return {"model": model_name, "sessions": sessions, "threats": threats, "timeline": buckets,
            "summary": {"total": len(results), "flagged": len(flagged),
                        "flagged_pct": round(100 * len(flagged) / len(results), 1),
                        "scan_ms": round(AI["scan_ms"], 2)},
            "stats": site_stats()}


if __name__ == "__main__":
    app.run(debug=True)
