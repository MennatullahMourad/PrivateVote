"""
AI Activity Monitor — anomaly detection on voting activity (Isolation Forest).

Features per session (computed from Election.activity_log):
    - attempts per minute
    - number of failed signature checks
    - number of ballots requested from the same device
    - time between actions (mean / min)

Data: SIMULATED. `simulate_sessions` creates normal voters plus injected attack
patterns with labels, so the model can be evaluated on held-out data.
The report must say clearly that the data is simulated and real-world
performance is unknown. Show only metrics computed by `evaluate`.
"""


def simulate_sessions(n_normal=500, n_attack=50, seed=42):
    """Returns (features: list[dict], labels: list[int])  1 = attack, 0 = normal."""
    raise NotImplementedError


def session_features(activity_log):
    """Turn Election.activity_log into one feature dict per session."""
    raise NotImplementedError


class AnomalyMonitor:
    @classmethod
    def train(cls, normal_features, seed=42):
        raise NotImplementedError

    def score(self, features):
        """Returns list of dicts: session, score (0-1), is_suspicious, reasons (list[str])."""
        raise NotImplementedError

    def evaluate(self, features, labels):
        """Returns dict: precision, recall, f1 (on held-out simulated data)."""
        raise NotImplementedError
