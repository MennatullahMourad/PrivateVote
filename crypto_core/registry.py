"""
Single list of all algorithms. The Crypto Lab page builds its menus from here,
so a new algorithm only needs to be added in this file.

ALGORITHMS[name] = {
    "category":   "Classical" | "Modern Symmetric" | "Public Key" | "Hashing",
    "encrypt":    function(text, key) -> str   (for hashing: the hash function)
    "decrypt":    function(text, key) -> str   or None for hashing
    "key_hint":   text shown under the key field
    "sample_key": a valid key for demos and Compare All (None = generated)
}
"""
from . import classical as c
from . import modern as m

ALGORITHMS = {
    "Caesar": dict(category="Classical", encrypt=c.caesar_encrypt, decrypt=c.caesar_decrypt,
                   key_hint="Integer shift, e.g. 3", sample_key="3"),
    "Affine": dict(category="Classical", encrypt=c.affine_encrypt, decrypt=c.affine_decrypt,
                   key_hint="a,b with gcd(a,26)=1, e.g. 5,8", sample_key="5,8"),
    "Monoalphabetic": dict(category="Classical", encrypt=c.monoalphabetic_encrypt,
                           decrypt=c.monoalphabetic_decrypt,
                           key_hint="Keyword (e.g. ZEBRAS) or 26-letter alphabet",
                           sample_key="ZEBRAS"),
    "Playfair": dict(category="Classical", encrypt=c.playfair_encrypt,
                     decrypt=c.playfair_decrypt,
                     key_hint="Keyword, e.g. MONARCHY", sample_key="MONARCHY"),
    "Hill": dict(category="Classical", encrypt=c.hill_encrypt, decrypt=c.hill_decrypt,
                 key_hint="4 or 9 numbers, e.g. 3,3,2,5 (invertible mod 26)",
                 sample_key="3,3,2,5"),
    "Vigenere": dict(category="Classical", encrypt=c.vigenere_encrypt,
                     decrypt=c.vigenere_decrypt,
                     key_hint="Keyword, e.g. LEMON", sample_key="LEMON"),
    "Autokey": dict(category="Classical", encrypt=c.autokey_encrypt, decrypt=c.autokey_decrypt,
                    key_hint="Keyword, e.g. DECEPTIVE", sample_key="DECEPTIVE"),
    "One-Time Pad": dict(category="Classical", encrypt=c.otp_encrypt, decrypt=c.otp_decrypt,
                         key_hint="Random letters, at least as long as the message",
                         sample_key=None),
    "Rail Fence": dict(category="Classical", encrypt=c.rail_fence_encrypt,
                       decrypt=c.rail_fence_decrypt,
                       key_hint="Number of rails, e.g. 3", sample_key="3"),
    "Row Transposition": dict(category="Classical", encrypt=c.row_transposition_encrypt,
                              decrypt=c.row_transposition_decrypt,
                              key_hint="Digits 1..n (e.g. 4312567) or keyword",
                              sample_key="4312567"),
    "DES": dict(category="Modern Symmetric", encrypt=m.des_encrypt, decrypt=m.des_decrypt,
                key_hint="Password (key derived with PBKDF2)", sample_key="demo-password"),
    "3DES": dict(category="Modern Symmetric", encrypt=m.tdes_encrypt, decrypt=m.tdes_decrypt,
                 key_hint="Password (key derived with PBKDF2)", sample_key="demo-password"),
    "AES": dict(category="Modern Symmetric", encrypt=m.aes_encrypt, decrypt=m.aes_decrypt,
                key_hint="Password (AES-256 key derived with PBKDF2)",
                sample_key="demo-password"),
    "RSA": dict(category="Public Key", encrypt=m.rsa_encrypt, decrypt=m.rsa_decrypt,
                key_hint="Encrypt: public key | Decrypt: private key", sample_key=None),
    "SHA-256": dict(category="Hashing", encrypt=lambda t, k=None: m.sha256_hex(t),
                    decrypt=None, key_hint="No key (one-way hash)", sample_key=""),
    "HMAC-SHA256": dict(category="Hashing", encrypt=m.hmac_sha256_hex, decrypt=None,
                        key_hint="Secret key", sample_key="demo-secret"),
}

CATEGORIES = ["Classical", "Modern Symmetric", "Public Key", "Hashing"]


import time

# Ciphers that work on letters only and add padding (X / Z), as in the sections.
# Their round-trip is checked on the letters, ignoring spaces and the padding.
LETTERS_ONLY = {"Playfair", "Hill", "Row Transposition"}
_rsa_pair = None


def _session_rsa_keys():
    """One RSA key pair per program run (generating it takes about a second)."""
    global _rsa_pair
    if _rsa_pair is None:
        _rsa_pair = m.rsa_generate(2048)
    return _rsa_pair


def _letters(s):
    return "".join(ch for ch in s.upper() if ch.isalpha()).replace("J", "I")


def _same(name, original, recovered):
    if name not in LETTERS_ONLY:
        return recovered == original
    o, r = _letters(original), _letters(recovered)
    if name == "Playfair":                       # filler X between doubled letters, Z at the end
        return o.replace("X", "") == r.replace("X", "").rstrip("Z") or o == r
    return r.startswith(o) and set(r[len(o):]) <= {"X"}


def compare_all(text):
    """
    Encrypt `text` with every algorithm.
    Returns a list of dicts:
        name, category, key, output, roundtrip_ok (True/False/None for hashes), ms, error
    ms = time to encrypt AND decrypt (hashes: time to hash).
    """
    if not text:
        raise ValueError("Please enter some text first.")
    rows = []
    for name, a in ALGORITHMS.items():
        row = dict(name=name, category=a["category"], key=a["sample_key"], output="",
                   roundtrip_ok=None, ms=0.0, error="")
        try:
            if name == "One-Time Pad":
                row["key"] = c.generate_otp_key(text)
            t0 = time.perf_counter()
            if name == "RSA":
                private_pem, public_pem = _session_rsa_keys()
                row["key"] = "RSA-2048 key pair"
                t0 = time.perf_counter()               # do not count key generation
                out = a["encrypt"](text, public_pem)
                back = a["decrypt"](out, private_pem)
            else:
                out = a["encrypt"](text, row["key"])
                back = a["decrypt"](out, row["key"]) if a["decrypt"] else None
            row["ms"] = round((time.perf_counter() - t0) * 1000, 3)
            row["output"] = out
            if back is not None:
                row["roundtrip_ok"] = _same(name, text, back)
        except NotImplementedError:
            row["error"] = "Not implemented yet."
        except ValueError as e:                    # e.g. RSA message too long, no letters
            row["error"] = str(e)
        rows.append(row)
    return rows
