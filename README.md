# PrivateVote — صوتك سرّك

[![tests](https://github.com/MennatullahMourad/PrivateVote/actions/workflows/tests.yml/badge.svg)](https://github.com/MennatullahMourad/PrivateVote/actions/workflows/tests.yml)

A secure electronic voting web app and cryptography lab, built for the **Computer Security & Cryptography**
course at Delta University for Science and Technology. Every vote is **secret**, **counted once**, and
**protected against tampering**, and every algorithm in the course syllabus can be tried in the app.

The project also includes an **AI Monitor** page that uses an Isolation Forest to flag unusual voting sessions.

![Home](docs/figures/home.png)

## Features

| Module | What it does | Technique |
|---|---|---|
| Home | Overview of the project and live election numbers | – |
| Crypto Lab | Encrypt, decrypt, hash or verify text with any of 16 algorithms; **Compare All** runs one text through every algorithm | Classical, DES, 3DES, AES, RSA, SHA-256 |
| Vote | Register with a voter ID, receive a blindly signed ballot and cast a sealed vote; attacker mode tries a double vote, a forged ballot and a board edit | RSA blind signature, AES + RSA hybrid encryption |
| Results | Public board of sealed ballots, hash-chain check, receipt lookup and the tally after the election is closed | SHA-256 hash chain |
| AI Monitor | Flags unusual voting sessions and compares the model with a rule baseline | Isolation Forest (scikit-learn) |
| About | How the system works and its limitations | – |

| | |
|---|---|
| ![Crypto Lab](docs/figures/crypto-lab.png) | ![Compare All](docs/figures/compare-all.png) |
| ![Vote](docs/figures/vote.png) | ![Results Board](docs/figures/results-board.png) |

<details>
<summary>Original design concept</summary>

![Design mockup](docs/figures/design-mockup.jpg)

</details>

## Algorithms

| Category | Algorithms |
|---|---|
| Classical | Caesar, Affine, Monoalphabetic, Playfair, Hill, Vigenère, Autokey, One-Time Pad, Rail Fence, Row Transposition |
| Modern symmetric | DES, 3DES, AES (CBC, random IV, key from password with PBKDF2, HMAC-SHA256 tag) |
| Public key | RSA-2048 (OAEP encryption, PSS signatures) |
| Hashing | SHA-256, HMAC-SHA256 |

For DES, 3DES and AES, a wrong key or a changed ciphertext is rejected with a clear error instead of
returning wrong text.

## How the voting is secured

| Step | Mechanism | What it guarantees |
|---|---|---|
| 1. Eligibility | The Registrar checks the voter ID against the list and issues one ballot per ID | Only listed voters, once |
| 2. Secrecy | RSA blind signature: the token is blinded before the Registrar signs it | The Registrar knows *who* got a ballot but cannot link it to the vote |
| 3. Sealed vote | Each vote is encrypted with a fresh AES key, wrapped with the Tallier's RSA public key | Votes are opened only when the election is closed |
| 4. One vote per ballot | The Registrar's signature is checked and each token can be used once | No forged or reused ballots |
| 5. Tamper-evident board | Every entry stores `SHA-256(previous hash + entry)` | Changing any entry breaks the chain and the tally is refused |
| 6. Receipt | Each voter gets a receipt | Confirm the ballot is on the board without revealing the vote |

In this demo, blinding and unblinding run on the server on the voter's behalf; in a real system they would
run on the voter's own device.

## AI Monitor

![AI Monitor](docs/figures/ai-monitor.png)

An **Isolation Forest** (scikit-learn) is trained only on normal voting sessions and flags sessions that
look unusual. It is compared with a simple rule baseline (any feature beyond the normal 99th percentile).

| Item | Details |
|---|---|
| Features per session | Attempts per minute, failed signatures, invalid voter-ID attempts, ballots per device, mean time between actions |
| Attack types | Brute force, double voting, ballot stuffing, bots, and an "evasive" type that stays just under the rule thresholds |
| Training data | 800 simulated normal sessions |
| Test data | 400 normal + 100 attack simulated sessions |

**Limitations.** The training and test sessions are **simulated**. The results show how the method behaves
on this simulation, not on real election traffic.

## Getting started

Tested with Python 3.11.

```bash
git clone https://github.com/MennatullahMourad/PrivateVote.git
cd PrivateVote
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

> On Windows, use `python -m pip` and `python -m pytest` as shown. Running `pip.exe` directly can be
> blocked by Smart App Control.

### Tests

```bash
python -m pytest -q
```

81 tests cover every algorithm (including wrong keys, changed messages and bad input), the voting protocol
and its attacks, the AI monitor and the web API. They also run automatically on GitHub for every push and
pull request.

## Project structure

```
PrivateVote/
├── app.py               # Flask routes and JSON API
├── templates/           # HTML pages (base.html = shared header and footer)
├── static/              # css, js, img
├── crypto_core/         # classical.py, modern.py, registry.py (all algorithms + Compare All)
├── voting/              # election.py (registrar, blind signature, sealed votes, board, tally)
├── ai_monitor/          # monitor.py (simulated sessions, Isolation Forest, rule baseline)
├── tests/               # pytest tests
└── docs/figures/        # images used in this README
```

## Team

| Member |
|---|
| Mennatullah Mourad |
| Shimaa Mansour |
| Mariam Ahmed |

University project, Computer Security & Cryptography, Delta University for Science and Technology.
PrivateVote is a fictional system and is not linked to any real election authority.
