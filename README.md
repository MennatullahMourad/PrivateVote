# PrivateVote — صوتك سرّك

A secure electronic voting web app and cryptography lab, built for the
**Computer Security & Cryptography** course.

- **Crypto Lab** — encrypt, decrypt, hash and verify with all 16 syllabus algorithms,
  and compare them side by side.
- **Vote** — eligibility check and blind signatures, so the system knows *who may vote*
  but not *how they voted*. One vote per voter.
- **Results Board** — every ballot is posted on a public board protected by a SHA-256
  hash chain; results are shown only after the election closes.
- **AI Monitor** — anomaly detection (Isolation Forest) that flags suspicious voting
  activity.

## Algorithms

| Category | Algorithms |
|---|---|
| Classical | Caesar, Affine, Monoalphabetic, Playfair, Hill, Vigenère, Autokey, One-Time Pad, Rail Fence, Row Transposition |
| Modern symmetric | DES, 3DES, AES |
| Public key | RSA (encryption + digital signatures) |
| Hashing | SHA-256, HMAC-SHA256 (PBKDF2 for key derivation) |

## Run locally

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Tests

```bash
python -m pytest -q
```
Tests for parts that are not written yet are reported as **skipped**; they run
automatically once the function is implemented.

## Project structure

```
app.py               Flask routes
templates/           HTML pages (base.html = shared header and footer)
static/css|js|img    styles, scripts, images
crypto_core/         classical.py, modern.py, registry.py (list of all algorithms)
voting/              election.py (registrar, blind signature, board, tally)
ai_monitor/          monitor.py (simulated activity, Isolation Forest)
tests/               pytest tests
```

> University project. PrivateVote is a fictional system and is not linked to any
> real election authority.
