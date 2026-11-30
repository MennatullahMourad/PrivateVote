from crypto_core.registry import ALGORITHMS, compare_all


def test_sixteen_algorithms_registered():
    assert len(ALGORITHMS) == 16


# ---------------- Compare All ----------------
def test_compare_all_every_algorithm_roundtrips():
    rows = compare_all("Meet me at the polling station")
    assert len(rows) == len(ALGORITHMS)
    for r in rows:
        assert r["error"] == "", r
        if r["roundtrip_ok"] is not None:
            assert r["roundtrip_ok"], r["name"]


def test_compare_all_reports_errors_per_row():
    rows = {r["name"]: r for r in compare_all("x" * 400)}     # too long for RSA
    assert rows["RSA"]["error"] and rows["Caesar"]["roundtrip_ok"]
