"""
Classical ciphers from the syllabus (Lectures 2-3, Sections 2-5).

Contract for every cipher:
    <name>_encrypt(text: str, key) -> str
    <name>_decrypt(text: str, key) -> str
    - raise ValueError("readable message") for an empty text or an invalid key;
      the web page shows this message to the user.

Conventions (follow the sections, so results can be checked by hand):
    - Caesar, Affine, Monoalphabetic, Vigenere, Autokey, One-Time Pad:
      encrypt letters only, keep case, leave spaces/digits/punctuation as they are.
    - Playfair: 5x5 matrix, I/J share a cell, filler X between doubled letters,
      pad an odd final letter with Z (Section 3 example: MONARCHY).
    - Hill: C = K . P mod 26 (column vectors, Section 4), 2x2 or 3x3 key,
      reject keys whose determinant has no inverse mod 26.
    - Rail Fence: key = number of rails (>= 2), rearranges every character.
    - Row Transposition: key = digits 1..n (e.g. 4312567) or a keyword, pad with X.

The tests in tests/test_classical.py contain the expected outputs.
"""
import secrets
import string


def caesar_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    try:
        shift = int(key)
    except (TypeError, ValueError):
        raise ValueError("Caesar key must be an integer.")

    result = ""
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result += chr((ord(ch) - base + shift) % 26 + base)
        else:
            result += ch
    return result

def caesar_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    try:
        shift = int(key)
    except (TypeError, ValueError):
        raise ValueError("Caesar key must be an integer.")

    result = ""
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result += chr((ord(ch) - base - shift) % 26 + base)
        else:
            result += ch
    return result

def affine_encrypt(text, key):
    """key: 'a,b' with gcd(a, 26) == 1."""
    raise NotImplementedError


def affine_decrypt(text, key):
    raise NotImplementedError


def monoalphabetic_encrypt(text, key):
    """key: keyword (e.g. ZEBRAS) or a full 26-letter alphabet."""
    raise NotImplementedError


def monoalphabetic_decrypt(text, key):
    raise NotImplementedError


def playfair_encrypt(text, key):
    raise NotImplementedError


def playfair_decrypt(text, key):
    raise NotImplementedError


def hill_encrypt(text, key):
    """key: '3,3,2,5' (row by row) or a 4/9-letter keyword like 'GYBNQKURP'."""
    raise NotImplementedError


def hill_decrypt(text, key):
    raise NotImplementedError


def vigenere_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not isinstance(key, str) or not key.isascii() or not key.isalpha():
        raise ValueError("Vigenere key must contain letters only.")

    shifts = [ord(k) - ord("A") for k in key.upper()]
    result = ""
    i = 0  # counts only the letters we encrypt
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = shifts[i % len(shifts)]
            result += chr((ord(ch) - base + shift) % 26 + base)
            i += 1
        else:
            result += ch
    return result

def vigenere_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not isinstance(key, str) or not key.isascii() or not key.isalpha():
        raise ValueError("Vigenere key must contain letters only.")

    shifts = [ord(k) - ord("A") for k in key.upper()]
    result = ""
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = shifts[i % len(shifts)]
            result += chr((ord(ch) - base - shift) % 26 + base)
            i += 1
        else:
            result += ch
    return result
 
def autokey_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not isinstance(key, str) or not key.isascii() or not key.isalpha():
        raise ValueError("Autokey key must contain letters only.")

    stream = [ord(k) - ord("A") for k in key.upper()]  # starts with the keyword
    result = ""
    i = 0  # counts only the letters
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            p = ord(ch) - base                    # plaintext letter as number
            result += chr((p + stream[i]) % 26 + base)
            stream.append(p)                      # this letter extends the key
            i += 1
        else:
            result += ch
    return result

def autokey_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not isinstance(key, str) or not key.isascii() or not key.isalpha():
        raise ValueError("Autokey key must contain letters only.")

    stream = [ord(k) - ord("A") for k in key.upper()]
    result = ""
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            p = (ord(ch) - base - stream[i]) % 26   # decrypted letter as number
            result += chr(p + base)
            stream.append(p)                        # it extends the key
            i += 1
        else:
            result += ch
    return result


def generate_otp_key(text):
    if not text:
        raise ValueError("Text must not be empty.")
    count = sum(1 for ch in text if ch.isascii() and ch.isalpha())
    return "".join(secrets.choice(string.ascii_uppercase) for _ in range(count))


def otp_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not isinstance(key, str) or not key.isascii() or not key.isalpha():
        raise ValueError("One-Time Pad key must contain letters only.")
    letters = sum(1 for ch in text if ch.isascii() and ch.isalpha())
    if len(key) < letters:
        raise ValueError("One-Time Pad key must be at least as long as the text.")

    shifts = [ord(k) - ord("A") for k in key.upper()]
    result = ""
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result += chr((ord(ch) - base + shifts[i]) % 26 + base)
            i += 1
        else:
            result += ch
    return result

def otp_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    if not isinstance(key, str) or not key.isascii() or not key.isalpha():
        raise ValueError("One-Time Pad key must contain letters only.")
    letters = sum(1 for ch in text if ch.isascii() and ch.isalpha())
    if len(key) < letters:
        raise ValueError("One-Time Pad key must be at least as long as the text.")

    shifts = [ord(k) - ord("A") for k in key.upper()]
    result = ""
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result += chr((ord(ch) - base - shifts[i]) % 26 + base)
            i += 1
        else:
            result += ch
    return result

def rail_fence_encrypt(text, key):
    raise NotImplementedError


def rail_fence_decrypt(text, key):
    raise NotImplementedError


def row_transposition_encrypt(text, key):
    raise NotImplementedError


def row_transposition_decrypt(text, key):
    raise NotImplementedError
