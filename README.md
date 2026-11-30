# PrivateVote — صوتك سرّك

[![tests](https://github.com/MennatullahMourad/PrivateVote/actions/workflows/tests.yml/badge.svg)](https://github.com/MennatullahMourad/PrivateVote/actions/workflows/tests.yml)

A secure electronic voting web app and cryptography lab, built for the
**Computer Security & Cryptography** course at Delta University for Science and Technology.

Every vote is **secret**, **counted once**, and **protected against tampering**, and every
algorithm in the course syllabus can be tried in the app.

**Demo video:** _link will be added here_

---

## Pages

| Page | What it does |
|---|---|
| **Home** | Overview of the project and live election numbers. |
| **Crypto Lab** | Choose any of the 16 algorithms and encrypt, decrypt, hash or verify text. **Compare All** runs one text through every algorithm and shows each output, its time and whether decryption returned the original. |
| **Vote** | Register with a voter ID, receive a blindly signed ballot, and cast a sealed vote. An attacker mode tries a double vote, a forged ballot and a board edit. |
| **Results** | The public board of sealed ballots, a hash-chain check, receipt lookup, and the tally after the election is closed. |
| **AI Monitor** | Anomaly detection on voting sessions: flagged sessions, a timeline and the evaluation of the model against a rule baseline. |
| **About** | How the system works and its limitations. |

## Algorithms

| Category | Algorithms |
|---|---|
| Classical | Caesar, Affine, Monoalphabetic, Playfair, Hill, Vigenère, Autokey, One-Time Pad, Rail Fence, Row Transposition |
| Modern symmetric | DES, 3DES, AES (CBC, random IV, key from password with PBKDF2, HMAC-SHA256 tag) |
| Public key | RSA-2048 (OAEP encryption, PSS signatures) |
| Hashing | SHA-256, HMAC-SHA256 |

For DES, 3DES and AES, a wrong key or a changed ciphertext is rejected with a clear error
instead of returning wrong text.

## How the voting is secured

1. **Eligibility** — the Registrar checks the voter ID against the list and issues only one ballot per ID.
2. **Secrecy (RSA blind signature)** — the token is blinded before the Registrar signs it,
   so the Registrar knows *who* got a ballot but cannot link the ballot to the vote.
3. **Sealed vote** — each vote is encrypted with a fresh AES key, and that key is wrapped with the
   Tallier's RSA public key. Votes are opened only when the election is closed and tallied.
4. **One vote per ballot** — the Registrar's signature is checked and each token can be used once.
5. **Tamper-evident board** — every entry stores `SHA-256(previous hash + entry)`. Changing any entry
   breaks the chain and the tally is refused.
6. **Receipt** — each voter gets a receipt to confirm their ballot is on the board without revealing the vote.

In this demo, blinding and unblinding run on the server on the voter's behalf; in a real system
they would run on the voter's own device.

## AI security feature

An **Isolation Forest** (scikit-learn) is trained only on normal voting sessions and flags sessions
that look unusual. Each session is described by five features: attempts per minute, failed signatures,
invalid voter-ID attempts, ballots per device and the mean time between actions.
It is compared with a simple rule baseline (any feature beyond the normal 99th percentile).

Attack types: brute force, double voting, ballot stuffing, bots, and an "evasive" type that stays
just under the rule thresholds.

> **Note:** the training and test sessions are **simulated** (800 normal sessions for training,
> 400 normal + 100 attack sessions for testing). The results show how the method behaves on this
> simulation, not on real election traffic.

## Run locally

Tested with Python 3.11.

```bash
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

> On Windows, use `python -m pip` and `python -m pytest` as shown. Running `pip.exe` directly
> can be blocked by Smart App Control.

## Tests

```bash
python -m pytest -q
```

81 tests cover every algorithm (including wrong keys, changed messages and bad input), the voting
protocol and its attacks, the AI monitor and the web API. They also run automatically on GitHub
for every push and pull request.

## Project structure

```
app.py               Flask routes and JSON API
templates/           HTML pages (base.html = shared header and footer)
static/css|js|img    styles, scripts, images
crypto_core/         classical.py, modern.py, registry.py (all algorithms + Compare All)
voting/              election.py (registrar, blind signature, sealed votes, board, tally)
ai_monitor/          monitor.py (simulated sessions, Isolation Forest, rule baseline)
tests/               pytest tests
```

## Team

| Name | Student ID |
|---|---|
| Mennatullah Mourad | 4241344 |
| Shimaa Mansour | 4241580 |
| Mariam Ahmed | 4241552 |

> University project. PrivateVote is a fictional system and is not linked to any
> real election authority.
