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
    """Numbers for the stats row. They come from the running election and the
    AI monitor once those modules are connected; until then they are zero."""
    return {"registered": 0, "votes": 0, "integrity": "—", "suspicious": 0}


@app.route("/")
def home():
    return render_template("index.html", active="home", stats=site_stats())


@app.route("/lab")
def lab():
    return render_template("lab.html", active="lab")


@app.route("/vote")
def vote():
    return render_template("vote.html", active="vote")


@app.route("/results")
def results():
    return render_template("results.html", active="results")


@app.route("/ai")
def ai():
    return render_template("ai.html", active="ai")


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


if __name__ == "__main__":
    app.run(debug=True)
