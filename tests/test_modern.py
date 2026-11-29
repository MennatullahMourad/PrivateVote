"""DES / 3DES / AES, RSA and hashing, including failure cases
(wrong key, modified ciphertext, bad input) required by the project instructions."""
import pytest

from crypto_core import modern as m


# ---------------- modern symmetric ----------------
@pytest.mark.parametrize("name", ["DES", "3DES", "AES"])
def test_symmetric_roundtrip(name):
    msg = "PrivateVote ballot: candidate 2 — نص عربي"
    token = m.symmetric_encrypt(name, msg, "pass123")
    assert m.symmetric_decrypt(name, token, "pass123") == msg


@pytest.mark.parametrize("name", ["DES", "3DES", "AES"])
def test_symmetric_wrong_password(name):
    token = m.symmetric_encrypt(name, "secret", "right")
    with pytest.raises(m.IntegrityError):
        m.symmetric_decrypt(name, token, "wrong")


@pytest.mark.parametrize("name", ["DES", "3DES", "AES"])
def test_symmetric_modified_ciphertext(name):
    import base64
    raw = bytearray(base64.b64decode(m.symmetric_encrypt(name, "secret message", "k")))
    raw[20] ^= 0x01                                  # flip one bit
    with pytest.raises(m.IntegrityError):
        m.symmetric_decrypt(name, base64.b64encode(raw).decode(), "k")


def test_same_plaintext_gives_different_ciphertext():
    assert m.aes_encrypt("hello", "k") != m.aes_encrypt("hello", "k")   # random salt + IV


def test_bad_base64():
    with pytest.raises(ValueError):
        m.aes_decrypt("not base64 !!", "k")


# ---------------- RSA ----------------
@pytest.fixture(scope="module")
def rsa_keys():
    return m.rsa_generate(2048)


def test_rsa_roundtrip(rsa_keys):
    priv, pub = rsa_keys
    assert m.rsa_decrypt(m.rsa_encrypt("hi Bob", pub), priv) == "hi Bob"


def test_rsa_wrong_key(rsa_keys):
    priv, pub = rsa_keys
    other_priv, _ = m.rsa_generate(2048)
    with pytest.raises(m.IntegrityError):
        m.rsa_decrypt(m.rsa_encrypt("hi", pub), other_priv)


def test_rsa_decrypt_with_public_key_rejected(rsa_keys):
    priv, pub = rsa_keys
    with pytest.raises(ValueError):
        m.rsa_decrypt(m.rsa_encrypt("hi", pub), pub)


def test_rsa_message_too_long(rsa_keys):
    _, pub = rsa_keys
    with pytest.raises(ValueError):
        m.rsa_encrypt("A" * 500, pub)


def test_rsa_signature(rsa_keys):
    priv, pub = rsa_keys
    sig = m.rsa_sign("vote=2", priv)
    assert m.rsa_verify("vote=2", sig, pub)
    assert not m.rsa_verify("vote=3", sig, pub)       # modified message detected


# ---------------- hashing ----------------
def test_sha256_known():
    assert m.sha256_hex("abc") == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_and_hmac_verification():
    h = m.sha256_hex("ballot")
    assert m.verify_hash("ballot", h)
    assert not m.verify_hash("ballots", h)
    t = m.hmac_sha256_hex("ballot", "k1")
    assert m.verify_hmac("ballot", "k1", t)
    assert not m.verify_hmac("ballot", "k2", t)
