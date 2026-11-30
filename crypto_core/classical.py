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
from math import gcd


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


def _parse_affine_key(key):
    try:
        parts = str(key).split(",")
        if len(parts) != 2:
            raise ValueError
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        raise ValueError("Affine key must be two integers like '5,8'.")
    if gcd(a, 26) != 1:
        raise ValueError("Affine key 'a' must be coprime with 26.")
    return a, b


def affine_encrypt(text, key):
    """key: 'a,b' with gcd(a, 26) == 1."""
    if not text:
        raise ValueError("Text must not be empty.")
    a, b = _parse_affine_key(key)

    result = ""
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result += chr((a * (ord(ch) - base) + b) % 26 + base)
        else:
            result += ch
    return result


def affine_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    a, b = _parse_affine_key(key)
    a_inv = pow(a, -1, 26)

    result = ""
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result += chr((a_inv * (ord(ch) - base - b)) % 26 + base)
        else:
            result += ch
    return result


def _build_mono_alphabet(key):
    if not isinstance(key, str) or not key.strip():
        raise ValueError("Monoalphabetic key must be a non-empty string.")
    cleaned = "".join(ch.upper() for ch in key if ch.isascii() and ch.isalpha())
    if not cleaned or len(cleaned) != len(key.replace(" ", "")):
        raise ValueError("Monoalphabetic key must contain letters only.")

    seen = []
    for ch in cleaned:
        if ch not in seen:
            seen.append(ch)

    if len(cleaned) == 26:
        if len(seen) != 26:
            raise ValueError("26-letter monoalphabetic key must not have duplicate letters.")
        return "".join(seen)

    for ch in string.ascii_uppercase:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def monoalphabetic_encrypt(text, key):
    """key: keyword (e.g. ZEBRAS) or a full 26-letter alphabet."""
    if not text:
        raise ValueError("Text must not be empty.")
    cipher_alpha = _build_mono_alphabet(key)

    result = ""
    for ch in text:
        if ch.isascii() and ch.isalpha():
            idx = ord(ch.upper()) - ord("A")
            mapped = cipher_alpha[idx]
            result += mapped if ch.isupper() else mapped.lower()
        else:
            result += ch
    return result


def monoalphabetic_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    cipher_alpha = _build_mono_alphabet(key)

    result = ""
    for ch in text:
        if ch.isascii() and ch.isalpha():
            idx = cipher_alpha.index(ch.upper())
            plain_ch = string.ascii_uppercase[idx]
            result += plain_ch if ch.isupper() else plain_ch.lower()
        else:
            result += ch
    return result


def _build_playfair_grid(key):
    if not isinstance(key, str) or not key.strip():
        raise ValueError("Playfair key must be a non-empty string.")
    cleaned = "".join(
        ("I" if ch.upper() == "J" else ch.upper())
        for ch in key
        if ch.isascii() and ch.isalpha()
    )
    if not cleaned:
        raise ValueError("Playfair key must contain letters.")

    grid_letters = []
    for ch in cleaned:
        if ch not in grid_letters:
            grid_letters.append(ch)
    for ch in string.ascii_uppercase:
        if ch == "J":
            continue
        if ch not in grid_letters:
            grid_letters.append(ch)

    grid = [grid_letters[i : i + 5] for i in range(0, 25, 5)]
    pos = {grid[r][c]: (r, c) for r in range(5) for c in range(5)}
    return grid, pos


def _prepare_playfair_pairs(text):
    letters = [
        ("I" if ch.upper() == "J" else ch.upper())
        for ch in text
        if ch.isascii() and ch.isalpha()
    ]
    if not letters:
        raise ValueError("Text must contain alphabetic letters for Playfair.")

    pairs = []
    i = 0
    while i < len(letters):
        a = letters[i]
        if i + 1 >= len(letters):
            pairs.append((a, "Z"))
            i += 1
        else:
            b = letters[i + 1]
            if a == b:
                filler = "Q" if a == "X" else "X"
                pairs.append((a, filler))
                i += 1
            else:
                pairs.append((a, b))
                i += 2
    return pairs


def playfair_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    grid, pos = _build_playfair_grid(key)
    pairs = _prepare_playfair_pairs(text)

    out = []
    for a, b in pairs:
        r1, c1 = pos[a]
        r2, c2 = pos[b]
        if r1 == r2:
            out.append(grid[r1][(c1 + 1) % 5])
            out.append(grid[r2][(c2 + 1) % 5])
        elif c1 == c2:
            out.append(grid[(r1 + 1) % 5][c1])
            out.append(grid[(r2 + 1) % 5][c2])
        else:
            out.append(grid[r1][c2])
            out.append(grid[r2][c1])
    return "".join(out)


def playfair_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    grid, pos = _build_playfair_grid(key)
    letters = [
        ("I" if ch.upper() == "J" else ch.upper())
        for ch in text
        if ch.isascii() and ch.isalpha()
    ]
    if not letters or len(letters) % 2 != 0:
        raise ValueError("Playfair ciphertext must have an even number of letters.")

    out = []
    for i in range(0, len(letters), 2):
        a, b = letters[i], letters[i + 1]
        r1, c1 = pos[a]
        r2, c2 = pos[b]
        if r1 == r2:
            out.append(grid[r1][(c1 - 1) % 5])
            out.append(grid[r2][(c2 - 1) % 5])
        elif c1 == c2:
            out.append(grid[(r1 - 1) % 5][c1])
            out.append(grid[(r2 - 1) % 5][c2])
        else:
            out.append(grid[r1][c2])
            out.append(grid[r2][c1])
    return "".join(out)


def _det_mod26(mat):
    n = len(mat)
    if n == 2:
        return (mat[0][0] * mat[1][1] - mat[0][1] * mat[1][0]) % 26
    if n == 3:
        a, b, c = mat[0]
        d, e, f = mat[1]
        g, h, i = mat[2]
        val = (
            a * (e * i - f * h)
            - b * (d * i - f * g)
            + c * (d * h - e * g)
        )
        return val % 26
    raise ValueError("Hill key matrix must be 2x2 or 3x3.")


def _inv_matrix_mod26(mat):
    n = len(mat)
    det = _det_mod26(mat)
    if gcd(det, 26) != 1:
        raise ValueError("Hill key matrix is not invertible modulo 26.")
    det_inv = pow(det, -1, 26)

    if n == 2:
        a, b = mat[0]
        c, d = mat[1]
        adj = [[d, -b], [-c, a]]
        return [[(det_inv * adj[r][col]) % 26 for col in range(2)] for r in range(2)]

    cof = [[0] * 3 for _ in range(3)]
    for r in range(3):
        for col in range(3):
            minor = [
                [mat[i][j] for j in range(3) if j != col]
                for i in range(3)
                if i != r
            ]
            m_det = minor[0][0] * minor[1][1] - minor[0][1] * minor[1][0]
            sign = 1 if (r + col) % 2 == 0 else -1
            cof[r][col] = sign * m_det

    adj = [[cof[col][r] for col in range(3)] for r in range(3)]
    return [[(det_inv * adj[r][col]) % 26 for col in range(3)] for r in range(3)]


def _parse_hill_key(key):
    if isinstance(key, str):
        s = key.strip()
        if not s:
            raise ValueError("Hill key must not be empty.")
        if "," in s:
            try:
                nums = [int(x.strip()) % 26 for x in s.split(",")]
            except ValueError:
                raise ValueError("Numeric Hill key must contain comma-separated integers.")
        else:
            if not s.isascii() or not s.isalpha():
                raise ValueError("Keyword Hill key must contain letters only.")
            nums = [ord(ch.upper()) - ord("A") for ch in s]
    elif isinstance(key, (list, tuple)):
        try:
            nums = [int(x) % 26 for x in key]
        except (TypeError, ValueError):
            raise ValueError("Hill key elements must be integers.")
    else:
        raise ValueError("Invalid Hill key format.")

    if len(nums) == 4:
        mat = [nums[0:2], nums[2:4]]
    elif len(nums) == 9:
        mat = [nums[0:3], nums[3:6], nums[6:9]]
    else:
        raise ValueError("Hill key must have 4 (2x2) or 9 (3x3) values.")

    det = _det_mod26(mat)
    if gcd(det, 26) != 1:
        raise ValueError("Hill key determinant has no inverse modulo 26.")
    return mat


def _mat_vec_mod26(mat, vec):
    n = len(mat)
    return [sum(mat[r][c] * vec[c] for c in range(n)) % 26 for r in range(n)]


def hill_encrypt(text, key):
    """key: '3,3,2,5' (row by row) or a 4/9-letter keyword like 'GYBNQKURP'."""
    if not text:
        raise ValueError("Text must not be empty.")
    mat = _parse_hill_key(key)
    n = len(mat)

    letters = [ch for ch in text if ch.isascii() and ch.isalpha()]
    if not letters:
        raise ValueError("Text must contain alphabetic letters for Hill cipher.")

    padded = letters[:]
    while len(padded) % n != 0:
        padded.append("X")

    out_chars = []
    for i in range(0, len(padded), n):
        block = padded[i : i + n]
        vec = [ord(ch.upper()) - ord("A") for ch in block]
        enc_vec = _mat_vec_mod26(mat, vec)
        for idx, val in enumerate(enc_vec):
            out_chars.append(chr(val + ord("A")))      # uppercase, as in the sections
    return "".join(out_chars)


def hill_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    mat = _parse_hill_key(key)
    inv_mat = _inv_matrix_mod26(mat)
    n = len(mat)

    letters = [ch for ch in text if ch.isascii() and ch.isalpha()]
    if not letters or len(letters) % n != 0:
        raise ValueError(f"Hill ciphertext letter count must be a multiple of {n}.")

    out_chars = []
    for i in range(0, len(letters), n):
        block = letters[i : i + n]
        vec = [ord(ch.upper()) - ord("A") for ch in block]
        dec_vec = _mat_vec_mod26(inv_mat, vec)
        for idx, val in enumerate(dec_vec):
            out_chars.append(chr(val + ord("A")))      # uppercase, as in the sections
    return "".join(out_chars)


def vigenere_encrypt(text, key):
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

    stream = [ord(k) - ord("A") for k in key.upper()]
    result = ""
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            p = ord(ch) - base
            result += chr((p + stream[i]) % 26 + base)
            stream.append(p)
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
            p = (ord(ch) - base - stream[i]) % 26
            result += chr(p + base)
            stream.append(p)
            i += 1
        else:
            result += ch
    return result


def generate_otp_key(text):
    """Random letters, one per letter of `text` (use the `secrets` module)."""
    if not text:
        raise ValueError("Text must not be empty.")
    count = sum(1 for ch in text if ch.isascii() and ch.isalpha())
    return "".join(secrets.choice(string.ascii_uppercase) for _ in range(count))


def otp_encrypt(text, key):
    """Key must be at least as long as the number of letters in text."""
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


def _parse_rails(key, text_len):
    try:
        rails = int(key)
    except (TypeError, ValueError):
        raise ValueError("Rail Fence key must be an integer >= 2.")
    if rails < 2:
        raise ValueError("Rail Fence key must be at least 2.")
    if rails >= text_len:
        return text_len
    return rails


def rail_fence_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    rails = _parse_rails(key, len(text))
    if rails == 1 or rails >= len(text):
        return text

    fence = [[] for _ in range(rails)]
    row = 0
    step = 1
    for ch in text:
        fence[row].append(ch)
        if row == 0:
            step = 1
        elif row == rails - 1:
            step = -1
        row += step

    return "".join("".join(r) for r in fence)


def rail_fence_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    rails = _parse_rails(key, len(text))
    n = len(text)
    if rails == 1 or rails >= n:
        return text

    pattern = []
    row = 0
    step = 1
    for _ in range(n):
        pattern.append(row)
        if row == 0:
            step = 1
        elif row == rails - 1:
            step = -1
        row += step

    counts = [pattern.count(r) for r in range(rails)]
    slices = []
    idx = 0
    for cnt in counts:
        slices.append(list(text[idx : idx + cnt]))
        idx += cnt

    pointers = [0] * rails
    result = []
    for r in pattern:
        result.append(slices[r][pointers[r]])
        pointers[r] += 1
    return "".join(result)


def _column_order(key):
    if isinstance(key, int) or (isinstance(key, str) and key.strip().isdigit()):
        digits_str = str(key).strip()
        if not digits_str:
            raise ValueError("Row transposition key must not be empty.")
        try:
            ranks = [int(d) for d in digits_str]
        except ValueError:
            raise ValueError("Numeric row transposition key must contain digits.")
        n = len(ranks)
        if sorted(ranks) != list(range(1, n + 1)):
            raise ValueError(f"Numeric key must be a permutation of digits 1..{n}.")
        return [ranks.index(r) for r in range(1, n + 1)]

    if isinstance(key, str) and key.strip():
        kw = key.strip()
        indexed = sorted(enumerate(kw), key=lambda pair: (pair[1].upper(), pair[0]))
        return [idx for idx, _ in indexed]

    raise ValueError("Invalid row transposition key.")


def row_transposition_encrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    col_order = _column_order(key)
    cols = len(col_order)

    # letters only (as in the sections): spaces would reveal where words start
    padded = [ch for ch in text.upper() if "A" <= ch <= "Z"]
    if not padded:
        raise ValueError("Text must contain letters for Row Transposition.")
    while len(padded) % cols != 0:
        padded.append("X")

    rows = len(padded) // cols
    grid = [padded[r * cols : (r + 1) * cols] for r in range(rows)]

    out = []
    for c in col_order:
        for r in range(rows):
            out.append(grid[r][c])
    return "".join(out)


def row_transposition_decrypt(text, key):
    if not text:
        raise ValueError("Text must not be empty.")
    col_order = _column_order(key)
    cols = len(col_order)

    text = "".join(ch for ch in text.upper() if "A" <= ch <= "Z")
    if not text:
        raise ValueError("Ciphertext must contain letters.")
    if len(text) % cols != 0:
        raise ValueError("Row transposition ciphertext length must be a multiple of key length.")

    rows = len(text) // cols
    grid = [[""] * cols for _ in range(rows)]

    pos = 0
    for c in col_order:
        for r in range(rows):
            grid[r][c] = text[pos].upper()
            pos += 1

    return "".join("".join(row) for row in grid)