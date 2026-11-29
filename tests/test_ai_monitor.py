"""AI monitor: simulation, training, scoring, evaluation."""
from ai_monitor import (AnomalyMonitor, RuleBaseline, build_and_evaluate,
                        session_features, simulate_sessions)


def test_simulation_is_reproducible_and_labelled():
    a, la = simulate_sessions(100, 20, seed=1)
    b, lb = simulate_sessions(100, 20, seed=1)
    assert a == b and la == lb
    assert sum(la) == 20 and len(a) == 120
    assert {f["_type"] for f, l in zip(a, la) if l == 0} == {"normal"}


def test_scores_are_between_0_and_1():
    train, _ = simulate_sessions(300, 0, seed=3)
    m = AnomalyMonitor.train(train)
    test, _ = simulate_sessions(50, 10, seed=4)
    for r in m.score(test):
        assert 0.0 <= r["score"] <= 1.0
        assert isinstance(r["reasons"], list)


def test_obvious_attack_is_flagged_and_typical_voter_is_not():
    train, _ = simulate_sessions(500, 0, seed=5)
    m = AnomalyMonitor.train(train)
    bot = {"session": "S1", "attempts_per_min": 80, "failed_signatures": 0,
           "invalid_id_attempts": 0, "ballots_per_device": 1, "mean_interval_s": 0.1}
    voter = {"session": "S2", "attempts_per_min": 1.5, "failed_signatures": 0,
             "invalid_id_attempts": 0, "ballots_per_device": 1, "mean_interval_s": 30}
    r_bot, r_voter = m.score([bot, voter])
    assert r_bot["is_suspicious"] and "Abnormal timing (too fast)" in r_bot["reasons"]
    assert not r_voter["is_suspicious"]


def test_evaluation_uses_held_out_data_and_reports_metrics():
    models, metrics = build_and_evaluate(seed=42)
    for key in ("isolation_forest", "rules"):
        m = metrics[key]
        assert m["n"] == 500 and m["tp"] + m["fn"] == 100
        assert 0.0 <= m["precision"] <= 1.0 and 0.0 <= m["recall"] <= 1.0
        assert "normal" in m["flagged_rate_by_type"]


def test_session_features_from_activity_log():
    log = [
        {"time": 0, "session": "A", "device": "D1", "action": "register", "success": False},
        {"time": 1, "session": "A", "device": "D1", "action": "register", "success": True},
        {"time": 2, "session": "A", "device": "D1", "action": "cast", "success": False},
        {"time": 10, "session": "B", "device": "D2", "action": "register", "success": True},
    ]
    rows = {r["session"]: r for r in session_features(log)}
    assert rows["A"]["invalid_id_attempts"] == 1
    assert rows["A"]["ballots_per_device"] == 1
    assert rows["A"]["failed_signatures"] == 1
    assert rows["B"]["attempts_per_min"] == 1.0
    RuleBaseline.train(simulate_sessions(100, 0)[0]).score(list(rows.values()))
