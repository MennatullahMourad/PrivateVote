"""
Modern ciphers, public key and hashing from the syllabus (Lectures 4-6, Section 1).

Libraries are allowed (PyCryptodome, hashlib, hmac), but every team member must
be able to explain what happens inside.

Agreed design for DES / 3DES / AES (the same for all three):
    password --PBKDF2-HMAC-SHA256 (100,000 iterations, random 16-byte salt)--> key
    plaintext --CBC mode, random IV--> ciphertext
    HMAC-SHA256 over (salt + IV + ciphertext) appended as a tag ("Encrypt-then-MAC")
    output = base64(salt | IV | ciphertext | tag)
    -> a wrong password or a modified ciphertext raises IntegrityError
       BEFORE decryption.

RSA: 2048-bit keys, encryption with OAEP(SHA-256), signatures with SHA-256.
"""


class IntegrityError(ValueError):
    """Wrong key/password, or the ciphertext/message was modified."""


# ---------------- symmetric ----------------
def symmetric_encrypt(name, text, password):
    """name: 'DES' | '3DES' | 'AES'. Returns a base64 string."""
    raise NotImplementedError


def symmetric_decrypt(name, token, password):
    """Raises IntegrityError on wrong password or modified token."""
    raise NotImplementedError


def des_encrypt(text, key):  return symmetric_encrypt("DES", text, key)
def des_decrypt(text, key):  return symmetric_decrypt("DES", text, key)
def tdes_encrypt(text, key): return symmetric_encrypt("3DES", text, key)
def tdes_decrypt(text, key): return symmetric_decrypt("3DES", text, key)
def aes_encrypt(text, key):  return symmetric_encrypt("AES", text, key)
def aes_decrypt(text, key):  return symmetric_decrypt("AES", text, key)


# ---------------- RSA ----------------
def rsa_generate(bits=2048):
    """Returns (private_pem, public_pem) as strings."""
    raise NotImplementedError


def rsa_encrypt(text, public_pem):
    """ValueError if the message is too long for the key."""
    raise NotImplementedError


def rsa_decrypt(token, private_pem):
    """IntegrityError if the key is wrong or the token was modified."""
    raise NotImplementedError


def rsa_sign(text, private_pem):
    raise NotImplementedError


def rsa_verify(text, signature_b64, public_pem):
    """Returns True / False (never raises for a bad signature)."""
    raise NotImplementedError


# ---------------- hashing ----------------
def sha256_hex(text):
    raise NotImplementedError


def hmac_sha256_hex(text, key):
    raise NotImplementedError


def verify_hash(text, expected_hex):
    raise NotImplementedError


def verify_hmac(text, key, expected_hex):
    raise NotImplementedError
