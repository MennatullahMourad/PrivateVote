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

The web pages call ONLY the public methods below.
Every invalid action raises ValueError with a readable message.
"""


class Election:
    def __init__(self, candidates, eligible_ids):
        """candidates: list[str]; eligible_ids: list[str] of registered voter IDs."""
        raise NotImplementedError

    # ---- voter flow ----
    def register_and_get_ballot(self, voter_id):
        """Blind-signature flow. Returns a ballot token (dict) for the voter.
        ValueError if the ID is not eligible or already received a ballot."""
        raise NotImplementedError

    def cast_vote(self, ballot, candidate):
        """Returns a receipt string. ValueError if the token was already used,
        the signature is invalid, the candidate is unknown, or the election is closed."""
        raise NotImplementedError

    # ---- after voting ----
    def close(self):
        raise NotImplementedError

    def tally(self):
        """Only after close(). Returns {candidate: count}."""
        raise NotImplementedError

    def verify_board(self):
        """Recompute the hash chain. Returns (ok: bool, first_bad_index: int | None)."""
        raise NotImplementedError

    def verify_receipt(self, receipt):
        """True if the receipt's entry is on the board."""
        raise NotImplementedError

    # ---- data for the pages ----
    @property
    def board(self):
        """List of public entries: dicts with index, token_id, chain_hash."""
        raise NotImplementedError

    @property
    def activity_log(self):
        """List of events (input to ai_monitor): dicts with time, session, device,
        action, success."""
        raise NotImplementedError

    # ---- attacker mode (for the live demo) ----
    def attack_double_vote(self, ballot):
        """Try to reuse a used token. Must be rejected."""
        raise NotImplementedError

    def attack_forge_token(self):
        """Try to vote with a token not signed by the Registrar. Must be rejected."""
        raise NotImplementedError

    def attack_edit_board(self, index):
        """Change one stored entry. verify_board() must then report it."""
        raise NotImplementedError
