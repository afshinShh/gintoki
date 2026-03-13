"""
Gintoki API Fuzzer - Differential Analysis Engine
"""

from typing import List, Tuple

from models import ResponseData
from utils import Utils


class DifferentialAnalyzer:
    def __init__(self, baseline: ResponseData):
        self.baseline = baseline

    def compare(self, response: ResponseData) -> Tuple[float, List[str]]:
        if not response:
            return 0.0, ["NO_RESPONSE"]

        reasons = []
        score = 0.0

        if response.status_code != self.baseline.status_code:
            score += 0.6
            reasons.append(
                f"STATUS_CHANGE:{self.baseline.status_code}->{response.status_code}"
            )

        size_diff = abs(response.size - self.baseline.size)
        size_ratio = size_diff / (self.baseline.size + 1)
        if size_ratio > 0.10:
            score += 0.3
            reasons.append(f"SIZE_VAR:{int(size_ratio*100)}%")

        sim_ratio = Utils.similarity_ratio(
            self.baseline.body[:2048], response.body[:2048]
        )
        if sim_ratio < 0.85:
            score += 0.2
            reasons.append(f"SEMANTIC_SHIFT:{int(sim_ratio*100)}%")

        error_keywords = [
            "syntax error",
            "mysql",
            "stack trace",
            "exception",
            "ora-",
            "warning",
        ]
        for kw in error_keywords:
            if kw in response.body.lower() and kw not in self.baseline.body.lower():
                score += 0.8
                reasons.append(f"ERROR_LEAK:{kw}")

        return min(score, 1.0), reasons
