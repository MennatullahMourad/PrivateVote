"""
PrivateVote election logic.

Roles (separation of duties — no single party links a voter to a vote):
    Registrar : checks the voter ID is eligible and has not received a ballot yet,
                then signs the voter's BLINDED token with its RSA private key.
                It never sees the token itself.
    Voter     : creates a random token, blinds it (m' = m * r^e mod n), gets it
                signed (s' = m'^d mod n), unblinds it (s = s' * r^-1 mod n).
                Casts (token, signature, encrypted choice).
    Tallier   : checks the Registrar's signature on the token, rejects used tokens,
                stores the ballot sealed (AES key wrapped with the Tallier's RSA
                public key) until the election is closed.
    Board     : public list of entries; each entry stores
                chain_hash = SHA-256(previous_chain_hash + entry data).

The web pages call ONLY the public methods and properties below.
Every invalid action raises ValueError with a readable message.

JSON rule: the ballot and the receipt travel through the browser as JSON,
so every value inside them must be a str (hex or base64), not a big int
(JavaScript loses precision on large numbers such as RSA signatures).
"""
import hashlib
import math
import secrets
import time

from Crypto.PublicKey import RSA

from crypto_core import modern

GENESIS_HASH = "0" * 64      # "previous hash" of the first board entry


def _token_number(token_hex):
    """The number the Registrar signs: m = SHA-256(token) as an integer."""
    return int.from_bytes(hashlib.sha256(bytes.fromhex(token_hex)).digest(), "big")


def _token_id(token_hex):
    """Public ID of a token (shown on the board and used as the receipt).
    The token is put in one standard form first (lowercase hex, no spaces), so the
    same token written as UPPERCASE or with spaces still gets the same ID and
    cannot be used to vote twice. ValueError if it is not valid hex."""
    token_hex = bytes.fromhex(str(token_hex).strip()).hex()
    return hashlib.sha256(("id:" + token_hex).encode()).hexdigest()


class Election:
    def __init__(self, candidates, eligible_ids):
        """candidates: list[str]; eligible_ids: list[str] of registered voter IDs."""
        if not candidates:
            raise ValueError("The election needs at least one candidate.")
        if not eligible_ids:
            raise ValueError("The election needs at least one eligible voter.")
        self._candidates = list(candidates)
        self._eligible = set(eligible_ids)
        self._issued = set()          # voter IDs that already got a ballot
        self._used_tokens = set()     # token IDs that already voted
        self._entries = []            # board entries (with the sealed ballots)
        self._log = []                # activity log for the AI monitor
        self._closed = False

        # Registrar key: signs blinded tokens.
        reg_private, _ = modern.rsa_generate(2048)
        self._reg_key = RSA.import_key(reg_private)
        # Tallier key pair: wraps / unwraps the AES key of each ballot.
        self._tallier_private, self._tallier_public = modern.rsa_generate(2048)

    def _record(self, session, action, success):
        self._log.append({"time": time.time(), "session": session,
                          "device": "web-demo", "action": action, "success": success})

    # ---- Registrar ----
    def _registrar_sign(self, voter_id, blinded):
        """Sees only the voter ID and the BLINDED number, never the token."""
        if voter_id not in self._eligible:
            raise ValueError("This Voter ID is not on the list of eligible voters.")
        if voter_id in self._issued:
            raise ValueError("This Voter ID has already received a ballot.")
        self._issued.add(voter_id)
        return pow(blinded, self._reg_key.d, self._reg_key.n)        # s' = m'^d mod n

    def _signature_ok(self, token_hex, signature_hex):
        """Anyone with the Registrar's PUBLIC key can check: s^e mod n == m."""
        try:
            s = int(signature_hex, 16)
            m = _token_number(token_hex)
        except (TypeError, ValueError):
            return False
        n, e = self._reg_key.n, self._reg_key.e
        return 0 < s < n and pow(s, e, n) == m

    # ---- voter flow ----
    def register_and_get_ballot(self, voter_id):
        """Blind-signature flow. Returns the voter's ballot: a dict of str values
        (e.g. {"token": hex, "signature": hex}). The Registrar never sees "token".
        ValueError if the ID is not eligible or already received a ballot."""
        voter_id = str(voter_id).strip()
        session = "reg-" + hashlib.sha256(voter_id.encode()).hexdigest()[:10]
        n, e = self._reg_key.n, self._reg_key.e

        # Voter side: random token, then blind it.
        token = secrets.token_hex(32)
        m = _token_number(token)
        while True:
            r = secrets.randbelow(n - 2) + 2
            if math.gcd(r, n) == 1:
                break
        blinded = (m * pow(r, e, n)) % n                              # m' = m * r^e mod n

        try:
            blind_sig = self._registrar_sign(voter_id, blinded)
        except ValueError:
            self._record(session, "register", False)
            raise
        self._record(session, "register", True)

        # Voter side: unblind.
        signature = (blind_sig * pow(r, -1, n)) % n                   # s = s' * r^-1 mod n
        return {"token": token, "signature": format(signature, "x")}

    def cast_vote(self, ballot, candidate):
        """Returns a receipt string. ValueError if the token was already used,
        the signature is invalid, the candidate is unknown, or the election is closed."""
        if not isinstance(ballot, dict):
            raise ValueError("The ballot is missing or has the wrong format.")
        token = str(ballot.get("token", ""))
        signature = str(ballot.get("signature", ""))
        try:
            token_id = _token_id(token)
        except ValueError:
            token_id = "bad-token"
        session = "cast-" + token_id[:10]

        def reject(reason):
            self._record(session, "cast", False)
            raise ValueError(reason)

        if self._closed:
            reject("The election is closed. No more votes are accepted.")
        if not self._signature_ok(token, signature):
            reject("Invalid ballot: the Registrar's signature does not match this token.")
        if token_id in self._used_tokens:
            reject("This ballot has already been used. Each ballot can vote only once.")
        if candidate not in self._candidates:
            reject("Unknown candidate. Please choose one of the listed candidates.")

        # Tallier: seal the vote. A fresh AES key per ballot, wrapped with RSA.
        aes_key = secrets.token_hex(16)
        sealed_vote = modern.aes_encrypt(candidate, aes_key)
        wrapped_key = modern.rsa_encrypt(aes_key, self._tallier_public)

        index = len(self._entries)
        prev = self._entries[-1]["chain_hash"] if self._entries else GENESIS_HASH
        entry = {"index": index, "token_id": token_id,
                 "sealed_vote": sealed_vote, "wrapped_key": wrapped_key}
        entry["chain_hash"] = self._chain_hash(prev, entry)
        self._entries.append(entry)
        self._used_tokens.add(token_id)
        self._record(session, "cast", True)
        return token_id

    @staticmethod
    def _chain_hash(prev_hash, entry):
        data = f'{entry["index"]}|{entry["token_id"]}|{entry["sealed_vote"]}|{entry["wrapped_key"]}'
        return hashlib.sha256((prev_hash + data).encode()).hexdigest()

    # ---- after voting ----
    def close(self):
        self._closed = True

    def tally(self):
        """Only after close(). Returns {candidate: count}."""
        if not self._closed:
            raise ValueError("Results are available only after the election is closed.")
        ok, bad = self.verify_board()
        if not ok:
            raise ValueError(f"The board was modified at entry #{bad + 1}. Tally refused.")
        results = {c: 0 for c in self._candidates}
        for entry in self._entries:
            aes_key = modern.rsa_decrypt(entry["wrapped_key"], self._tallier_private)
            results[modern.aes_decrypt(entry["sealed_vote"], aes_key)] += 1
        return results

    def verify_board(self):
        """Recompute the hash chain. Returns (ok: bool, first_bad_index: int | None)."""
        prev = GENESIS_HASH
        for entry in self._entries:
            if self._chain_hash(prev, entry) != entry["chain_hash"]:
                return False, entry["index"]
            prev = entry["chain_hash"]
        return True, None

    def verify_receipt(self, receipt):
        """True if the receipt's entry is on the board."""
        receipt = str(receipt or "").strip().lower()
        if not receipt:
            raise ValueError("Please paste your receipt.")
        return any(e["token_id"] == receipt for e in self._entries)

    # ---- data for the pages ----
    @property
    def closed(self):
        """True after close()."""
        return self._closed

    @property
    def issued_ids(self):
        """Set of voter IDs that already received a ballot (for the stats row)."""
        return set(self._issued)

    @property
    def board(self):
        """List of public entries: dicts with index, token_id, chain_hash."""
        return [{"index": e["index"], "token_id": e["token_id"], "chain_hash": e["chain_hash"]}
                for e in self._entries]

    @property
    def activity_log(self):
        """List of events (input to ai_monitor): dicts with time, session, device,
        action, success."""
        return [dict(e) for e in self._log]

    # ---- attacker mode (for the live demo) ----
    def attack_double_vote(self, ballot):
        """Try to reuse a used token. Must be rejected: raise ValueError with the reason."""
        token = str((ballot or {}).get("token", "")) if isinstance(ballot, dict) else ""
        try:
            used = _token_id(token) in self._used_tokens
        except ValueError:
            used = False
        if not used:
            raise ValueError("This ballot has not voted yet, so there is nothing to reuse.")
        self.cast_vote(ballot, self._candidates[0])        # raises: already used

    def attack_forge_token(self):
        """Try to vote with a token not signed by the Registrar.
        Must be rejected: raise ValueError with the reason."""
        fake = {"token": secrets.token_hex(32),
                "signature": format(secrets.randbelow(self._reg_key.n), "x")}
        self.cast_vote(fake, self._candidates[0])          # raises: bad signature

    def attack_edit_board(self, index):
        """Change one stored entry (no exception). verify_board() must then report it."""
        if not 0 <= index < len(self._entries):
            raise ValueError("There is no board entry with this index.")
        entry = self._entries[index]
        entry["sealed_vote"] = modern.aes_encrypt(self._candidates[-1], secrets.token_hex(16))