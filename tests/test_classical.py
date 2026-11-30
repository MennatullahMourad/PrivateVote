"""Classical ciphers. Expected values come from the course sections
(Playfair MONARCHY, Hill CYFZ -> GOLD, Vigenere LEMON / KEY) and the textbook."""
import pytest

from crypto_core import classical as c


# ---------------- known-answer tests (from lectures / sections) ----------------
def test_caesar_textbook():
    assert c.caesar_encrypt("meet me after the toga party", 3) == "phhw ph diwhu wkh wrjd sduwb"


def test_affine_roundtrip_and_value():
    assert c.affine_encrypt("AFFINE", "5,8") == "IHHWVC"
    assert c.affine_decrypt("IHHWVC", "5,8") == "AFFINE"


def test_vigenere_section4_examples():
    assert c.vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
    assert c.vigenere_decrypt("DYRYVGKPQZSGXX", "KEY") == "TUTORIALSPOINT"


def test_autokey_textbook():
    assert c.autokey_encrypt("WEAREDISCOVEREDSAVEYOURSELF", "DECEPTIVE") == \
        "ZICVTWQNGKZEIIGASXSTSLVVWLA"


def test_playfair_section3_example():
    # Section 3 worked example: keyword MONARCHY, pairs IN ST RU ME NT SZ
    assert c.playfair_encrypt("instruments", "MONARCHY") == "GATLMZCLRQTX"
    assert c.playfair_decrypt("GATLMZCLRQTX", "MONARCHY") == "INSTRUMENTSZ"
    assert c.playfair_encrypt("balloon", "MONARCHY") == "IBSUPMNA"    # LL split with X


def test_hill_examples():
    assert c.hill_encrypt("ACT", "GYBNQKURP") == "POH"
    assert c.hill_decrypt("POH", "GYBNQKURP") == "ACT"
    # Section 4 exercise 7 (C = K.P mod 26): decrypt CYFZ with K = [[2,3],[3,6]]
    assert c.hill_decrypt("CYFZ", "2,3,3,6") == "GOLD"
    assert c.hill_encrypt("GOLD", "2,3,3,6") == "CYFZ"


def test_rail_fence_textbook():
    assert c.rail_fence_encrypt("WEAREDISCOVEREDFLEEATONCE", 3) == "WECRLTEERDSOEEFEAOCAIVDEN"


def test_row_transposition_textbook():
    ct = c.row_transposition_encrypt("attackpostponeduntiltwoamxyz", "4312567")
    assert ct == "TTNAAPTMTSUOAODWCOIXKNLYPETZ"
    assert c.row_transposition_decrypt(ct, "4312567") == "ATTACKPOSTPONEDUNTILTWOAMXYZ"


def test_otp_roundtrip():
    msg = "Vote for candidate B"
    key = c.generate_otp_key(msg)
    assert c.otp_decrypt(c.otp_encrypt(msg, key), key) == msg


# ---------------- invalid keys / incorrect inputs ----------------
@pytest.mark.parametrize("fn,key", [
    (c.affine_encrypt, "13,5"),          # 13 has no inverse mod 26
    (c.hill_encrypt, "2,4,6,8"),         # determinant not invertible
    (c.hill_encrypt, "1,2,3"),           # wrong size
    (c.caesar_encrypt, "abc"),
    (c.rail_fence_encrypt, "1"),
    (c.row_transposition_encrypt, "1135"),
    (c.vigenere_encrypt, "1234"),
])
def test_invalid_keys_raise(fn, key):
    with pytest.raises(ValueError):
        fn("HELLO WORLD", key)


def test_empty_text_rejected():
    with pytest.raises(ValueError):
        c.caesar_encrypt("", 3)


def test_otp_key_too_short():
    with pytest.raises(ValueError):
        c.otp_encrypt("HELLO WORLD", "ABC")


def test_row_transposition_letters_only():
    ct = c.row_transposition_encrypt("attack postponed", "ZEBRAS")
    assert " " not in ct
    assert c.row_transposition_decrypt(ct, "ZEBRAS").startswith("ATTACKPOSTPONED")


def test_hill_output_is_uppercase():
    assert c.hill_encrypt("Help", "3,3,2,5") == c.hill_encrypt("HELP", "3,3,2,5")
