"""Vote API. Input checks run now; the full election flow runs automatically
once voting/election.py is implemented (until then those tests are skipped)."""
import pytest

import app as app_module
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    c = app.test_client()
    r = c.post("/api/vote/reset", json={})
    if r.status_code == 501:
        c.not_ready = True
    else:
        c.not_ready = False
    return c


def need_election(client):
    if client.not_ready:
        pytest.skip("voting/election.py not implemented yet")


def test_info_lists_four_candidates(client):
    data = client.get("/api/vote/info").get_json()
    assert [c["id"] for c in data["candidates"]] == ["A", "B", "C", "D"]


def test_vote_page_loads(client):
    r = client.get("/vote")
    assert r.status_code == 200 and b"Voting Booth" in r.data


@pytest.mark.parametrize("url, body, message", [
    ("/api/vote/register", {"voter_id": ""}, "Voter ID"),
    ("/api/vote/cast", {"candidate": "A"}, "ballot"),
    ("/api/vote/cast", {"ballot": {"token": "x"}, "candidate": "Z"}, "choose a candidate"),
    ("/api/vote/verify-receipt", {"receipt": ""}, "receipt"),
    ("/api/vote/attack", {"type": "nope"}, "Unknown attack"),
])
def test_bad_requests(client, url, body, message):
    r = client.post(url, json=body)
    assert r.status_code == 400 and message in r.get_json()["error"]


def test_full_election_flow(client):
    need_election(client)
    ballot = client.post("/api/vote/register", json={"voter_id": "2024001"}).get_json()["ballot"]
    assert all(isinstance(v, str) for v in ballot.values()), "ballot values must be strings (JSON rule)"
    receipt = client.post("/api/vote/cast", json={"ballot": ballot, "candidate": "B"}).get_json()["receipt"]
    # same voter cannot get a second ballot
    assert client.post("/api/vote/register", json={"voter_id": "2024001"}).status_code == 400
    # not eligible
    assert client.post("/api/vote/register", json={"voter_id": "9999999"}).status_code == 400
    # double vote and forged ballot are blocked
    assert client.post("/api/vote/attack", json={"type": "double", "ballot": ballot}).get_json()["blocked"]
    assert client.post("/api/vote/attack", json={"type": "forge"}).get_json()["blocked"]
    # receipt is on the board, chain is valid
    assert client.post("/api/vote/verify-receipt", json={"receipt": receipt}).get_json()["found"]
    assert client.post("/api/vote/verify", json={}).get_json()["valid"]
    # no tally before closing
    assert client.post("/api/vote/tally", json={}).status_code == 400
    client.post("/api/vote/close", json={})
    assert client.post("/api/vote/tally", json={}).get_json()["results"]["B"] == 1
    # editing the board is detected
    edit = client.post("/api/vote/attack", json={"type": "edit", "index": 0}).get_json()
    assert edit["detected"] and edit["first_bad_index"] == 0
