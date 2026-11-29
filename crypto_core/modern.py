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

import base64
import hashlib
import hmac

from Crypto.Cipher import AES, DES, DES3, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss
from Crypto.Util.Padding import pad, unpad


class IntegrityError(ValueError):
    """Wrong key/password, or the ciphertext/message was modified."""


# ---------------- symmetric ----------------
# name -> (cipher module, key size in bytes, block size in bytes)
CIPHERS = {"DES": (DES, 8, 8), "3DES": (DES3, 24, 8), "AES": (AES, 32, 16)}
SALT_SIZE = 16
TAG_SIZE = 32


def _derive_keys(password, salt, key_size):
    """PBKDF2 turns the password into two keys: one for encryption, one for HMAC."""
    material = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                                   100_000, dklen=key_size + 32)
    return material[:key_size], material[key_size:]


def _check_inputs(name, text, password):
    if name not in CIPHERS:
        raise ValueError("Unknown cipher. Choose DES, 3DES or AES.")
    if not text:
        raise ValueError("Text must not be empty.")
    if not password:
        raise ValueError("Password must not be empty.")


def symmetric_encrypt(name, text, password):
    """name: 'DES' | '3DES' | 'AES'. Returns a base64 string."""
    _check_inputs(name, text, password)
    module, key_size, block = CIPHERS[name]
    salt = get_random_bytes(SALT_SIZE)
    iv = get_random_bytes(block)
    enc_key, mac_key = _derive_keys(password, salt, key_size)
    cipher = module.new(enc_key, module.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(text.encode("utf-8"), block))
    data = salt + iv + ciphertext
    tag = hmac.new(mac_key, data, hashlib.sha256).digest()
    return base64.b64encode(data + tag).decode("ascii")


def symmetric_decrypt(name, token, password):
    """Raises IntegrityError on wrong password or modified token."""
    _check_inputs(name, token, password)
    module, key_size, block = CIPHERS[name]
    try:
        raw = base64.b64decode(token, validate=True)
    except ValueError:
        raise ValueError("Ciphertext is not valid base64.")
    if len(raw) < SALT_SIZE + block + block + TAG_SIZE:
        raise IntegrityError("Ciphertext is too short or incomplete.")
    data, tag = raw[:-TAG_SIZE], raw[-TAG_SIZE:]
    salt = data[:SALT_SIZE]
    iv = data[SALT_SIZE:SALT_SIZE + block]
    ciphertext = data[SALT_SIZE + block:]
    enc_key, mac_key = _derive_keys(password, salt, key_size)
    expected = hmac.new(mac_key, data, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise IntegrityError("Wrong password or the ciphertext was modified.")
    cipher = module.new(enc_key, module.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), block).decode("utf-8")


def des_encrypt(text, key):  return symmetric_encrypt("DES", text, key)
def des_decrypt(text, key):  return symmetric_decrypt("DES", text, key)
def tdes_encrypt(text, key): return symmetric_encrypt("3DES", text, key)
def tdes_decrypt(text, key): return symmetric_decrypt("3DES", text, key)
def aes_encrypt(text, key):  return symmetric_encrypt("AES", text, key)
def aes_decrypt(text, key):  return symmetric_decrypt("AES", text, key)


# ---------------- RSA ----------------
def _load_key(pem, need_private=False):
    try:
        key = RSA.import_key(pem)
    except (ValueError, IndexError, TypeError):
        raise ValueError("Invalid RSA key. Paste a full PEM key.")
    if need_private and not key.has_private():
        raise ValueError("This operation needs the private key, not the public key.")
    return key


def rsa_generate(bits=2048):
    """Returns (private_pem, public_pem) as strings."""
    if bits < 2048:
        raise ValueError("RSA key size must be at least 2048 bits.")
    key = RSA.generate(bits)
    private_pem = key.export_key().decode("ascii")
    public_pem = key.publickey().export_key().decode("ascii")
    return private_pem, public_pem


def rsa_encrypt(text, public_pem):
    """ValueError if the message is too long for the key."""
    if not text:
        raise ValueError("Text must not be empty.")
    key = _load_key(public_pem)
    data = text.encode("utf-8")
    # OAEP limit: key bytes - 2 * hash bytes - 2
    limit = key.size_in_bytes() - 2 * SHA256.digest_size - 2
    if len(data) > limit:
        raise ValueError(f"Message is too long for RSA (maximum {limit} bytes).")
    token = PKCS1_OAEP.new(key, hashAlgo=SHA256).encrypt(data)
    return base64.b64encode(token).decode("ascii")


def rsa_decrypt(token, private_pem):
    """IntegrityError if the key is wrong or the token was modified."""
    if not token:
        raise ValueError("Ciphertext must not be empty.")
    key = _load_key(private_pem, need_private=True)
    try:
        raw = base64.b64decode(token, validate=True)
        data = PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(raw)
    except ValueError:
        raise IntegrityError("Wrong private key or the ciphertext was modified.")
    return data.decode("utf-8")


def rsa_sign(text, private_pem):
    if not text:
        raise ValueError("Text must not be empty.")
    key = _load_key(private_pem, need_private=True)
    digest = SHA256.new(text.encode("utf-8"))
    return base64.b64encode(pss.new(key).sign(digest)).decode("ascii")


def rsa_verify(text, signature_b64, public_pem):
    """Returns True / False (never raises for a bad signature)."""
    key = _load_key(public_pem)
    digest = SHA256.new(text.encode("utf-8"))
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        pss.new(key).verify(digest, signature)
        return True
    except (ValueError, TypeError):
        return False


# ---------------- hashing ----------------
def sha256_hex(text):
    if not text:
        raise ValueError("Text must not be empty.")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_sha256_hex(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not key:
        raise ValueError("Key must not be empty.")
    return hmac.new(key.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


def _matches(actual_hex, expected_hex):
    expected = (expected_hex or "").strip().lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("Expected value must be 64 hexadecimal characters.")
    return hmac.compare_digest(actual_hex, expected)


def verify_hash(text, expected_hex):
    return _matches(sha256_hex(text), expected_hex)


def verify_hmac(text, key, expected_hex):
    return _matches(hmac_sha256_hex(text, key), expected_hex)