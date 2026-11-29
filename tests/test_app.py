"""Every page of the web app must load."""
import pytest

from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


@pytest.mark.parametrize("path", ["/", "/lab", "/vote", "/results", "/ai", "/about"])
def test_page_loads(client, path):
    r = client.get(path)
    assert r.status_code == 200
    assert b"PrivateVote" in r.data
