"""
AI Activity Monitor — anomaly detection on voting activity.

Idea
----
Every voting session (one device talking to the system) is summarised by a few
numbers ("features"). Normal voters behave in a similar way; attacks such as
brute-forcing voter IDs, ballot stuffing, double voting or bots look different.
An Isolation Forest learns what NORMAL sessions look like (unsupervised: it is
trained on normal sessions only) and gives every new session an anomaly score.

Features per session
--------------------
    attempts_per_min     how many requests the device sends per minute
    failed_signatures    ballots rejected because of a bad / reused signature
    invalid_id_attempts  registrations with a voter ID that is not eligible
    ballots_per_device   ballots requested from the same device
    mean_interval_s      average time between two actions (bots are very fast)

Data — IMPORTANT for the report
-------------------------------
There is no public dataset of e-voting sessions, so the data is SIMULATED by
`simulate_sessions`: normal voters plus four attack types, including "mild"
attacks that are deliberately close to normal behaviour. All metrics are
computed on a held-out simulated test set. They say how well the model
separates these simulated patterns; real-world performance is unknown.

Score
-----
score = the share of normal training sessions that look LESS unusual than this
session (0 … 1). Example: 0.99 means "more unusual than 99% of normal sessions".
A session is suspicious when score >= threshold (default 0.97).
"""
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = ["attempts_per_min", "failed_signatures", "invalid_id_attempts",
            "ballots_per_device", "mean_interval_s"]

ATTACK_TYPES = ["brute_force", "double_vote", "ballot_stuffing", "bot", "evasive"]
# "evasive" = a careful attacker who keeps EVERY feature inside the normal range,
# so no single number looks wrong, but the combination is unusual.

THREAT_LABELS = {
    "attempts_per_min": "Burst of attempts",
    "failed_signatures": "Repeated failed signatures",
    "invalid_id_attempts": "Invalid voter IDs",
    "ballots_per_device": "Many ballots from one device",
    "mean_interval_s": "Abnormal timing (too fast)",
}


# ---------------------------------------------------------------- simulation
def _normal(rng):
    return {
        "attempts_per_min": float(rng.gamma(2.0, 0.9)),                    # mostly 1–4
        "failed_signatures": int(rng.random() < 0.04),                      # rare honest mistake
        "invalid_id_attempts": int(rng.choice([0, 0, 0, 0, 0, 0, 1])),      # a typo sometimes
        "ballots_per_device": int(rng.choice([1] * 17 + [2, 2, 3])),        # shared family device
        "mean_interval_s": float(rng.uniform(6, 70)),
    }


def _attack(rng, kind, mild):
    s = _normal(rng)
    k = 0.45 if mild else 1.0           # mild = close to normal, harder to detect
    if kind == "brute_force":
        s["invalid_id_attempts"] = int(rng.integers(3, 6) if mild else rng.integers(8, 40))
        s["attempts_per_min"] = float(rng.uniform(5, 12) * (1 + k))
        s["mean_interval_s"] = float(rng.uniform(2, 8))
    elif kind == "double_vote":
        s["failed_signatures"] = int(rng.integers(2, 4) if mild else rng.integers(4, 15))
        s["attempts_per_min"] = float(rng.uniform(3, 8) * (1 + k))
    elif kind == "ballot_stuffing":
        s["ballots_per_device"] = int(rng.integers(4, 6) if mild else rng.integers(8, 30))
        s["invalid_id_attempts"] = int(rng.integers(0, 3))
    elif kind == "bot":
        s["mean_interval_s"] = float(rng.uniform(1.5, 4) if mild else rng.uniform(0.05, 1.2))
        s["attempts_per_min"] = float(rng.uniform(10, 25) if mild else rng.uniform(25, 90))
    elif kind == "evasive":
        s["attempts_per_min"] = float(rng.uniform(3.5, 5.5))
        s["failed_signatures"] = 1
        s["invalid_id_attempts"] = 1
        s["ballots_per_device"] = int(rng.choice([2, 3]))
        s["mean_interval_s"] = float(rng.uniform(6, 9))
    return s


def simulate_sessions(n_normal=500, n_attack=50, seed=42, mild_share=0.35):
    """Returns (features, labels). labels: 1 = attack, 0 = normal.
    Each feature dict also has "session", "device" and "_type" (attack type, or
    "normal"); "_type" is only for the report and is never given to the model."""
    rng = np.random.default_rng(seed)
    rows, labels = [], []
    for _ in range(n_normal):
        rows.append({**_normal(rng), "_type": "normal"})
        labels.append(0)
    for i in range(n_attack):
        kind = ATTACK_TYPES[i % len(ATTACK_TYPES)]
        rows.append({**_attack(rng, kind, mild=rng.random() < mild_share), "_type": kind})
        labels.append(1)
    order = rng.permutation(len(rows))
    rows = [rows[i] for i in order]
    labels = [labels[i] for i in order]
    for n, r in enumerate(rows):
        r["session"] = f"SESS-{(seed % 100) * 1000 + n:05d}"
        r["device"] = f"DEV-{int(rng.integers(1000, 9999))}"
    return rows, labels


def session_features(activity_log):
    """Turn Election.activity_log (list of dicts: time, session, device, action,
    success) into one feature dict per session.
    Actions used: "register" (success False = not eligible), "cast" (success
    False = rejected signature / reused ballot)."""
    sessions = {}
    for e in activity_log:
        sessions.setdefault(e["session"], []).append(e)
    rows = []
    for sid, events in sessions.items():
        events.sort(key=lambda e: e["time"])
        times = [e["time"] for e in events]
        span_min = max((times[-1] - times[0]) / 60.0, 1 / 60)   # at least one second
        gaps = np.diff(times) if len(times) > 1 else np.array([30.0])
        rows.append({
            "session": sid,
            "device": events[0].get("device", "?"),
            "attempts_per_min": len(events) / span_min if len(events) > 1 else 1.0,
            "failed_signatures": sum(1 for e in events if e["action"] == "cast" and not e["success"]),
            "invalid_id_attempts": sum(1 for e in events if e["action"] == "register" and not e["success"]),
            "ballots_per_device": sum(1 for e in events if e["action"] == "register" and e["success"]),
            "mean_interval_s": float(np.mean(gaps)),
            "_type": "live",
        })
    return rows


def _matrix(features):
    X = np.array([[f[k] for k in FEATURES] for f in features], dtype=float)
    X[:, FEATURES.index("mean_interval_s")] = np.log1p(X[:, FEATURES.index("mean_interval_s")])
    return X


def _metrics(pred, labels):
    pred, y = np.asarray(pred, dtype=int), np.asarray(labels, dtype=int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": len(y)}


class _Base:
    """Shared code: reasons and evaluation."""
    threshold = 0.97

    def _fit_reference(self, normal_features):
        X = _matrix(normal_features)
        self.p99 = np.percentile(X, 99, axis=0)
        self.p1 = np.percentile(X, 1, axis=0)

    def _reasons(self, x):
        out = []
        for j, name in enumerate(FEATURES):
            if name == "mean_interval_s":
                if x[j] < self.p1[j]:
                    out.append(THREAT_LABELS[name])
            elif x[j] > self.p99[j]:
                out.append(THREAT_LABELS[name])
        return out

    def score(self, features):
        """Returns list of dicts: session, device, score (0-1), is_suspicious, reasons."""
        if not features:
            return []
        X = _matrix(features)
        scores = self._scores(X)
        out = []
        for f, x, s in zip(features, X, scores):
            reasons = self._reasons(x)
            out.append({"session": f["session"], "device": f.get("device", "?"),
                        "score": round(float(s), 3), "is_suspicious": bool(s >= self.threshold),
                        "reasons": reasons})
        return out

    def evaluate(self, features, labels):
        """Precision / recall / F1 on (held-out, simulated) labelled sessions,
        plus the detection rate for each attack type and the false-alarm rate."""
        pred = [r["is_suspicious"] for r in self.score(features)]
        m = _metrics(pred, labels)
        per_type = {}
        for kind in ATTACK_TYPES + ["normal"]:
            idx = [i for i, f in enumerate(features) if f.get("_type") == kind]
            if idx:
                per_type[kind] = round(sum(pred[i] for i in idx) / len(idx), 3)
        m["flagged_rate_by_type"] = per_type     # attacks: detection rate; normal: false-alarm rate
        return m


class AnomalyMonitor(_Base):
    """Isolation Forest trained on normal sessions only."""
    name = "Isolation Forest"

    @classmethod
    def train(cls, normal_features, seed=42, threshold=0.97):
        m = cls()
        m.threshold = threshold
        X = _matrix(normal_features)
        m.model = IsolationForest(n_estimators=200, random_state=seed).fit(X)
        m._train_raw = np.sort(-m.model.score_samples(X))       # higher = more unusual
        m._fit_reference(normal_features)
        return m

    def _scores(self, X):
        raw = -self.model.score_samples(X)
        return np.searchsorted(self._train_raw, raw, side="right") / len(self._train_raw)


class RuleBaseline(_Base):
    """Simple baseline for comparison: suspicious if ANY feature is beyond the
    normal 99th percentile (or below the 1st percentile for timing)."""
    name = "Rule-based baseline"

    @classmethod
    def train(cls, normal_features, seed=42, threshold=0.97):
        m = cls()
        m._fit_reference(normal_features)
        return m

    def _scores(self, X):
        return np.array([1.0 if self._reasons(x) else 0.0 for x in X])


MODELS = {"isolation_forest": AnomalyMonitor, "rules": RuleBaseline}


def build_and_evaluate(seed=42):
    """Train both models on normal sessions and evaluate them on a held-out
    test set that the models never saw. Returns (models, metrics)."""
    train, _ = simulate_sessions(n_normal=800, n_attack=0, seed=seed)
    test, labels = simulate_sessions(n_normal=400, n_attack=100, seed=seed + 1)
    models, metrics = {}, {}
    for key, cls in MODELS.items():
        models[key] = cls.train(train, seed=seed)
        metrics[key] = models[key].evaluate(test, labels)
    return models, metrics
