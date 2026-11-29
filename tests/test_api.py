"""Crypto Lab API: input checks work now; crypto results are checked once the
crypto_core functions are written (until then the API answers 501)."""
import pytest

from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def run(client, **body):
    return client.post("/api/run", json=body)


def test_algorithms_list(client):
    data = client.get("/api/algorithms").get_json()
    assert len(data["algorithms"]) == 16
    assert data["categories"] == ["Classical", "Modern Symmetric", "Public Key", "Hashing"]


@pytest.mark.parametrize("body, message", [
    (dict(algorithm="Nope", operation="encrypt", text="hi", key="3"), "Unknown algorithm"),
    (dict(algorithm="Caesar", operation="explode", text="hi", key="3"), "Unknown operation"),
    (dict(algorithm="Caesar", operation="encrypt", text="", key="3"), "enter some text"),
    (dict(algorithm="Caesar", operation="encrypt", text="hi", key=""), "enter a key"),
    (dict(algorithm="SHA-256", operation="encrypt", text="hi"), "one-way hash"),
    (dict(algorithm="AES", operation="hash", text="hi", key="k"), "is a cipher"),
    (dict(algorithm="RSA", operation="encrypt", text="hi", key=""), "RSA key pair"),
])
def test_bad_requests_rejected(client, body, message):
    r = run(client, **body)
    assert r.status_code == 400
    assert message in r.get_json()["error"]


def _ok_or_not_ready(r):
    if r.status_code == 501:
        pytest.skip("crypto function not implemented yet")
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def test_caesar_through_api(client):
    data = _ok_or_not_ready(run(client, algorithm="Caesar", operation="encrypt", text="abc", key="3"))
    assert data["output"] == "def"


def test_invalid_key_message_reaches_page(client):
    r = run(client, algorithm="Hill", operation="encrypt", text="HELP", key="2,4,6,8")
    if r.status_code == 501:
        pytest.skip("crypto function not implemented yet")
    assert r.status_code == 400 and r.get_json()["error"]


def test_aes_wrong_password(client):
    enc = _ok_or_not_ready(run(client, algorithm="AES", operation="encrypt", text="vote", key="right"))
    r = run(client, algorithm="AES", operation="decrypt", text=enc["output"], key="wrong")
    assert r.status_code == 400


def test_hash_verify(client):
    h = _ok_or_not_ready(run(client, algorithm="SHA-256", operation="hash", text="ballot"))["output"]
    good = run(client, algorithm="SHA-256", operation="verify", text="ballot", expected=h).get_json()
    bad = run(client, algorithm="SHA-256", operation="verify", text="ballots", expected=h).get_json()
    assert good["output"].startswith("MATCH") and bad["output"].startswith("NO MATCH")


def test_compare_endpoint(client):
    data = _ok_or_not_ready(client.post("/api/compare", json={"text": "hello"}))
    assert len(data["rows"]) == 16
