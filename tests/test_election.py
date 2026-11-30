import pytest

from voting.election import Election


def make():
    return Election(["A", "B"], ["1", "2"])


@pytest.mark.parametrize("change", [str.upper, lambda t: "  " + t + " "])
def test_same_token_in_another_form_cannot_vote_twice(change):
    e = make()
    ballot = e.register_and_get_ballot("1")
    e.cast_vote(ballot, "A")
    copy = {"token": change(ballot["token"]), "signature": ballot["signature"]}
    with pytest.raises(ValueError, match="already been used"):
        e.cast_vote(copy, "A")


def test_tally_error_counts_entries_from_one():
    e = make()
    e.cast_vote(e.register_and_get_ballot("1"), "A")
    e.attack_edit_board(0)
    e.close()
    with pytest.raises(ValueError, match="entry #1"):
        e.tally()
