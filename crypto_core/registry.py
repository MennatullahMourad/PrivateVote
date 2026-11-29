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


def compare_all(text):
    """
    Encrypt `text` with every algorithm.
    Returns a list of dicts:
        name, category, key, output, roundtrip_ok (True/False/None for hashes), ms, error
    """
    raise NotImplementedError
